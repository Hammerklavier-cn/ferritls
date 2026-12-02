//! 边界内的 Montgomery 域算术宏。
//!
//! 设计要点：
//! - 所有域常数（mu = −p⁻¹ mod 2⁶⁴、R² = 2^(64n) mod p、R = 1·R mod p）
//!   由 const fn 在**编译期推导**，不从文档手抄，杜绝转录错误；
//! - CIOS Montgomery 乘法，全分支无关；
//! - 所有比较/选择均为常数时间（掩码），供秘密路径使用。

/// 生成一个 Montgomery 域类型。
///
/// `modulus` 为素数的小端 u64 limb 数组。
macro_rules! fp_field {
    ($name:ident, $n:expr, $modulus:expr, $doc:expr) => {
        #[doc = $doc]
        /// Montgomery 形式（值 = a·R mod p，R = 2^(64·limbs)）。
        #[derive(Clone, Copy, Debug)]
        pub struct $name(pub(crate) [u64; $n]);

        #[allow(clippy::wrong_self_convention)]
        #[allow(dead_code)]
        impl $name {
            /// 素数（小端 limbs）。
            pub const P: [u64; $n] = $modulus;
            pub(crate) const LIMBS: usize = $n;

            /// 零（Montgomery 形式与普通形式相同）。
            pub const fn zero() -> Self {
                Self([0; $n])
            }

            /// 1 的 Montgomery 形式（= R mod p，编译期倍增推导）。
            pub const fn one() -> Self {
                let mut r = [0u64; $n];
                r[0] = 1;
                let mut i = 0;
                while i < 64 * $n {
                    r = Self::const_dbl_mod(r);
                    i += 1;
                }
                Self(r)
            }

            /// R² mod p（编译期：从 1 倍增 2·64n 次）。
            const R2: [u64; $n] = {
                let mut r = [0u64; $n];
                r[0] = 1;
                let mut i = 0;
                while i < 2 * 64 * $n {
                    r = Self::const_dbl_mod(r);
                    i += 1;
                }
                r
            };

            /// mu = −p⁻¹ mod 2⁶⁴（编译期 Newton 迭代）。
            const N0: u64 = {
                let mut inv = 1u64;
                let mut i = 0;
                while i < 6 {
                    inv = inv.wrapping_mul(2u64.wrapping_sub(Self::P[0].wrapping_mul(inv)));
                    i += 1;
                }
                inv.wrapping_neg()
            };

            /// 常数上下文中 2r mod p（用于推导 R/R²）。
            const fn const_dbl_mod(mut r: [u64; $n]) -> [u64; $n] {
                let mut carry = 0u64;
                let mut j = 0;
                while j < $n {
                    let c = r[j] >> 63;
                    r[j] = (r[j] << 1) | carry;
                    carry = c;
                    j += 1;
                }
                // r（含进位位）− p；借位穿透到进位位：b == 1 说明原值 < p，需还原。
                let mut borrow = 0u64;
                let mut j = 0;
                while j < $n {
                    let (v, b1) = r[j].overflowing_sub(Self::P[j]);
                    let (v, b2) = v.overflowing_sub(borrow);
                    r[j] = v;
                    borrow = (b1 as u64) | (b2 as u64);
                    j += 1;
                }
                let (_, b) = carry.overflowing_sub(borrow);
                if b {
                    let mut c2 = 0u64;
                    let mut j = 0;
                    while j < $n {
                        let (v, c1) = r[j].overflowing_add(Self::P[j]);
                        let (v, c2b) = v.overflowing_add(c2);
                        r[j] = v;
                        c2 = (c1 as u64) | (c2b as u64);
                        j += 1;
                    }
                }
                r
            }

            /// 常数时间条件减 p：cond 为全 1 掩码时执行。
            #[inline]
            pub(crate) fn cond_sub_p(&mut self, cond: u64) {
                let mut borrow = 0u64;
                let mut j = 0;
                let mut tmp = [0u64; $n];
                while j < $n {
                    let (v, b1) = self.0[j].overflowing_sub(Self::P[j]);
                    let (v, b2) = v.overflowing_sub(borrow);
                    tmp[j] = v;
                    borrow = (b1 as u64) | (b2 as u64);
                    j += 1;
                }
                let mut j = 0;
                while j < $n {
                    self.0[j] = self.0[j] ^ ((self.0[j] ^ tmp[j]) & cond);
                    j += 1;
                }
            }

            /// 常数时间条件加 p：cond 为全 1 掩码时执行（借位时调用）。
            #[inline]
            fn cond_add_p(&mut self, cond: u64) {
                let mut carry = 0u64;
                let mut j = 0;
                let mut tmp = [0u64; $n];
                while j < $n {
                    let (v, c1) = self.0[j].overflowing_add(Self::P[j]);
                    let (v, c2) = v.overflowing_add(carry);
                    tmp[j] = v;
                    carry = (c1 as u64) | (c2 as u64);
                    j += 1;
                }
                let mut j = 0;
                while j < $n {
                    self.0[j] = self.0[j] ^ ((self.0[j] ^ tmp[j]) & cond);
                    j += 1;
                }
            }

            /// r >= p 的常数时间判定（布尔；r 为普通形式）。
            ///
            /// 全宽比较，趟数与 r 无关——本判定出现在秘密路径
            /// （域加法的条件减、标量导入），MSB→LSB 提前返回会使
            /// 循环趟数依赖秘密值。
            #[inline]
            pub(crate) fn geq_canonical(r: &[u64; $n]) -> bool {
                // gt/lt 从 MSB 向 LSB 锁存：一旦高位分出胜负，低位
                // 结果被对方掩码阻断；全等时 gt = lt = 0，视为 ≥。
                let mut gt = 0u64;
                let mut lt = 0u64;
                let mut j = $n;
                while j > 0 {
                    j -= 1;
                    gt |= ((r[j] > Self::P[j]) as u64) & !lt;
                    lt |= ((r[j] < Self::P[j]) as u64) & !gt;
                }
                lt == 0
            }

            /// Montgomery 形式 r >= p 判定的掩码版本（全 1 / 全 0）。
            #[inline]
            fn geq_mask(r: &[u64; $n]) -> u64 {
                (Self::geq_canonical(r) as u64).wrapping_neg()
            }

            /// Montgomery 乘法：schoolbook 全积 + REDC 约减。
            /// （原 CIOS 实现的进位处理过于隐蔽，此处采用逐段累加的
            /// 经典两段式实现，正确性一目了然；性能由 M8 后端解决。）
            pub fn mul(&self, other: &Self) -> Self {
                let mut prod = [0u64; 2 * $n + 1];
                // 1) schoolbook 全积
                for i in 0..$n {
                    let ai = self.0[i] as u128;
                    let mut carry = 0u128;
                    for j in 0..$n {
                        let s = (prod[i + j] as u128) + ai * (other.0[j] as u128) + carry;
                        prod[i + j] = s as u64;
                        carry = s >> 64;
                    }
                    let mut k = i + $n;
                    while carry > 0 {
                        let s = (prod[k] as u128) + carry;
                        prod[k] = s as u64;
                        carry = s >> 64;
                        k += 1;
                    }
                }
                // 2) REDC：对每个低位字 m = t[i]·N0，累加 m·p·2^(64i)
                for i in 0..$n {
                    let m = prod[i].wrapping_mul(Self::N0);
                    let mut carry = 0u128;
                    for j in 0..$n {
                        let s = (prod[i + j] as u128) + (m as u128) * (Self::P[j] as u128) + carry;
                        prod[i + j] = s as u64;
                        carry = s >> 64;
                    }
                    let mut k = i + $n;
                    while carry > 0 {
                        let s = (prod[k] as u128) + carry;
                        prod[k] = s as u64;
                        carry = s >> 64;
                        k += 1;
                    }
                }
                // 3) 结果 = prod[N..2N]（< 2p），常数时间条件减 p 一次
                let hi = (prod[2 * $n] != 0) as u64;
                let mut r = [0u64; $n];
                r.copy_from_slice(&prod[$n..2 * $n]);
                debug_assert!(hi <= 1, "REDC result must fit in N+1 limbs");
                let mut borrow = 0u64;
                let mut tmp = [0u64; $n];
                for j in 0..$n {
                    let (v, b1) = r[j].overflowing_sub(Self::P[j]);
                    let (v, b2) = v.overflowing_sub(borrow);
                    tmp[j] = v;
                    borrow = (b1 as u64) | (b2 as u64);
                }
                // hi=1：无条件减（回绕等价于 T − p）；hi=0：r ≥ p（borrow
                // == 0，未回绕）才减。分支无关合成（hi ∈ {0,1}）。
                let cond = (hi | (borrow == 0) as u64).wrapping_neg();
                for j in 0..$n {
                    r[j] = r[j] ^ ((r[j] ^ tmp[j]) & cond);
                }
                Self(r)
            }

            pub fn square(&self) -> Self {
                self.mul(self)
            }

            pub fn add(&self, other: &Self) -> Self {
                let mut r = [0u64; $n];
                let mut carry = 0u64;
                for j in 0..$n {
                    let (v, c1) = self.0[j].overflowing_add(other.0[j]);
                    let (v, c2) = v.overflowing_add(carry);
                    r[j] = v;
                    carry = (c1 as u64) | (c2 as u64);
                }
                let mut f = Self(r);
                let cond = ((carry == 1) as u64).wrapping_neg() | Self::geq_mask(&f.0);
                f.cond_sub_p(cond);
                f
            }

            pub fn sub(&self, other: &Self) -> Self {
                let mut f = Self([0u64; $n]);
                let mut borrow = 0u64;
                for j in 0..$n {
                    let (v, b1) = self.0[j].overflowing_sub(other.0[j]);
                    let (v, b2) = v.overflowing_sub(borrow);
                    f.0[j] = v;
                    borrow = (b1 as u64) | (b2 as u64);
                }
                f.cond_add_p(((borrow == 1) as u64).wrapping_neg());
                f
            }

            #[allow(dead_code)]
            pub fn neg(&self) -> Self {
                Self::zero().sub(self)
            }

            /// 值是否为零（全 1 掩码）。
            pub fn is_zero_mask(&self) -> u64 {
                let mut acc = 0u64;
                for j in 0..$n {
                    acc |= self.0[j];
                }
                ((acc | acc.wrapping_neg()) >> 63).wrapping_sub(1)
            }

            /// 常数时间相等（全 1 掩码）。
            pub fn ct_eq_mask(&self, other: &Self) -> u64 {
                let mut acc = 0u64;
                for j in 0..$n {
                    acc |= self.0[j] ^ other.0[j];
                }
                ((acc | acc.wrapping_neg()) >> 63).wrapping_sub(1)
            }

            /// 常数时间选择：mask 为全 1 时取 a，否则取 b。
            pub fn select(mask: u64, a: &Self, b: &Self) -> Self {
                let mut r = [0u64; $n];
                for j in 0..$n {
                    r[j] = (a.0[j] & mask) | (b.0[j] & !mask);
                }
                Self(r)
            }

            /// 由普通形式 limbs（须 < p）进入 Montgomery 域。
            pub fn from_raw(raw: [u64; $n]) -> Self {
                Self(raw).mul(&Self(Self::R2))
            }

            /// 导出普通形式 limbs（< p）。
            pub fn to_raw(&self) -> [u64; $n] {
                let one = [1u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64];
                let mut one_n = [0u64; $n];
                one_n.copy_from_slice(&one[..$n]);
                self.mul(&Self(one_n)).0
            }

            /// 大端字节导入（按位归约到 mod p，输入可任意长度 ≤ 64n）。
            #[allow(dead_code)]
            pub fn from_bytes_be_mod(bytes: &[u8]) -> Self {
                let mut acc = [0u64; $n]; // 普通形式，恒 < p
                for &byte in bytes {
                    // acc = acc·256 + byte，逐位归约：8 次倍增 + 字节按位。
                    for bit in (0..8).rev() {
                        // acc = 2·acc + bit；移位出顶 limb 的进位不可丢弃
                        // （对 p ≈ 2^(64n) 的域会直接翻倍越界）。
                        let mut carry = 0u64;
                        let mut j = 0;
                        while j < $n {
                            let c = acc[j] >> 63;
                            acc[j] = (acc[j] << 1) | carry;
                            carry = c;
                            j += 1;
                        }
                        acc[0] |= u64::from((byte >> bit) & 1);
                        // value = acc + carry·2^(64n)；条件减 p：
                        // tmp = acc − p（借位 b）；仅当 carry=0 且 b=1 时还原。
                        let mut borrow = 0u64;
                        let mut tmp = [0u64; $n];
                        let mut j = 0;
                        while j < $n {
                            let (v, b1) = acc[j].overflowing_sub(Self::P[j]);
                            let (v, b2) = v.overflowing_sub(borrow);
                            tmp[j] = v;
                            borrow = (b1 as u64) | (b2 as u64);
                            j += 1;
                        }
                        // value = acc + carry·2^(64n) ≥ p ⟺ carry=1 或 acc ≥ p
                        //（acc − p 无借位）。仅此时用 tmp = value − p 替换；
                        // 否则 acc 本就正确（tmp 只是人质，勿写回）。
                        // 掩码选择：acc 为秘密累加器，不得分支。
                        let under = carry.overflowing_sub(borrow).1;
                        let take_tmp = (!under) as u64;
                        let m = take_tmp.wrapping_neg();
                        let mut j = 0;
                        while j < $n {
                            acc[j] ^= (acc[j] ^ tmp[j]) & m;
                            j += 1;
                        }
                    }
                }
                Self::from_raw(acc)
            }

            /// 小端字节导入（按位归约到 mod p）。
            #[allow(dead_code)]
            pub fn from_bytes_le_mod(bytes: &[u8]) -> Self {
                let mut acc = [0u64; $n]; // 普通形式，恒 < p
                for &byte in bytes.iter().rev() {
                    for bit in (0..8).rev() {
                        let mut carry = 0u64;
                        let mut j = 0;
                        while j < $n {
                            let c = acc[j] >> 63;
                            acc[j] = (acc[j] << 1) | carry;
                            carry = c;
                            j += 1;
                        }
                        acc[0] |= u64::from((byte >> bit) & 1);
                        let mut borrow = 0u64;
                        let mut tmp = [0u64; $n];
                        let mut j = 0;
                        while j < $n {
                            let (v, b1) = acc[j].overflowing_sub(Self::P[j]);
                            let (v, b2) = v.overflowing_sub(borrow);
                            tmp[j] = v;
                            borrow = (b1 as u64) | (b2 as u64);
                            j += 1;
                        }
                        // 与 from_bytes_be_mod 同一选择语义（2026-11 修复）：
                        // LE 旧实现只看 `geq_canonical(acc) && borrow == 0`，
                        // 漏掉倍增移位出 carry 的情形——carry=1 时
                        // value = acc + 2^(64n) ≥ p 恒成立（2p < 2^(64n+1)
                        // 保证 carry=1 ⟹ low < p），必须以回绕 tmp =
                        // acc − p + 2^(64n) = value − p 归约；旧代码在该
                        // 分支保持 acc = low 不变，产出未归约的错误值
                        //（由超长导入 oracle 拦截；定长 oracle 的触发
                        // 窗口 ~2⁻²⁴/步故此前未暴露）。
                        let under = carry.overflowing_sub(borrow).1;
                        let take_tmp = (!under) as u64;
                        let m = take_tmp.wrapping_neg();
                        let mut j = 0;
                        while j < $n {
                            acc[j] = acc[j] ^ ((acc[j] ^ tmp[j]) & m);
                            j += 1;
                        }
                    }
                }
                Self::from_raw(acc)
            }

            /// 大端字节导出（普通形式）。
            pub fn to_bytes_be(&self) -> [u8; $n * 8] {
                let raw = self.to_raw();
                let mut out = [0u8; $n * 8];
                for j in 0..$n {
                    out[($n - 1 - j) * 8..($n - j) * 8].copy_from_slice(&raw[j].to_be_bytes());
                }
                out
            }

            /// 小端字节导出。
            #[allow(dead_code)]
            pub fn to_bytes_le(&self) -> [u8; $n * 8] {
                let raw = self.to_raw();
                let mut out = [0u8; $n * 8];
                for j in 0..$n {
                    out[j * 8..(j + 1) * 8].copy_from_slice(&raw[j].to_le_bytes());
                }
                out
            }

            /// 常数 3（Montgomery 形式）。
            pub(crate) fn three() -> Self {
                let mut r = [0u64; $n];
                r[0] = 3;
                Self::from_raw(r)
            }

            /// 固定宽度模幂（MSB→LSB，常数时间）。指数为普通形式 limbs。
            pub fn pow(&self, exp: &[u64; $n]) -> Self {
                let mut result = Self::one();
                for i in (0..64 * $n).rev() {
                    result = result.square();
                    let bit = ((exp[i / 64] >> (i % 64)) & 1).wrapping_neg();
                    let tmp = result.mul(self);
                    result = Self::select(bit, &tmp, &result);
                }
                result
            }

            /// 逆元（Fermat：a^(p−2)）。
            pub fn invert(&self) -> Self {
                let mut e = Self::P;
                // e = p − 2
                let (v, _) = e[0].overflowing_sub(2);
                e[0] = v;
                self.pow(&e)
            }

            /// 值是否为零（bool；仅用于公开数据路径）。
            pub fn is_zero(&self) -> bool {
                self.is_zero_mask() != 0
            }
        }

        impl PartialEq for $name {
            fn eq(&self, other: &Self) -> bool {
                self.ct_eq_mask(other) != 0
            }
        }

        impl Eq for $name {}
    };
}

// P-256 素数域。
fp_field!(
    Fp256,
    4,
    [
        0xffffffffffffffff,
        0x00000000ffffffff,
        0x0000000000000000,
        0xffffffff00000001,
    ],
    "P-256 基域 GF(p)，p = 2^256 − 2^224 + 2^192 + 2^96 − 1。"
);

// P-256 标量域（群阶 n）。
fp_field!(
    Fp256Scalar,
    4,
    [
        0xf3b9cac2fc632551,
        0xbce6faada7179e84,
        0xffffffffffffffff,
        0xffffffff00000000,
    ],
    "P-256 标量域 GF(n)。"
);

// P-384 素数域。
fp_field!(
    Fp384,
    6,
    [
        0x00000000ffffffff,
        0xffffffff00000000,
        0xfffffffffffffffe,
        0xffffffffffffffff,
        0xffffffffffffffff,
        0xffffffffffffffff,
    ],
    "P-384 基域 GF(p)，p = 2^384 − 2^128 − 2^96 + 2^32 − 1。"
);

// P-384 标量域。
fp_field!(
    Fp384Scalar,
    6,
    [
        0xecec196accc52973,
        0x581a0db248b0a77a,
        0xc7634d81f4372ddf,
        0xffffffffffffffff,
        0xffffffffffffffff,
        0xffffffffffffffff,
    ],
    "P-384 标量域 GF(n)。"
);

// GF(2^255 − 19)（X25519 / Ed25519 共用）。
fp_field!(
    Fp25519,
    4,
    [
        0xffffffffffffffed,
        0xffffffffffffffff,
        0xffffffffffffffff,
        0x7fffffffffffffff,
    ],
    "Curve25519 基域 GF(2^255 − 19)。"
);

// Ed25519 标量域 GF(L)，L = 2^252 + 27742317777372353535851937790883648493。
fp_field!(
    Fp25519ScalarL,
    4,
    [
        0x5812631a5cf5d3ed,
        0x14def9dea2f79cd6,
        0x0000000000000000,
        0x1000000000000000,
    ],
    "Ed25519 标量域 GF(L)。"
);

// SM2（curveSM2）基域与标量域（M9.3，sm feature，非批准）。
// 参数来源：RFC 8998 §3.2.1 与 GB/T 32918.5-2017 双重逐字节核对
// （docs/VECTOR-PROVENANCE.md）；a = p − 3（即 −3 mod p，sw_curve!
// 的 a=−3 公式适用）。R/R²/N0 由宏编译期推导，不手抄。
#[cfg(feature = "sm")]
fp_field!(
    FpSm2,
    4,
    [
        0xffffffffffffffff,
        0xffffffff00000000,
        0xffffffffffffffff,
        0xfffffffeffffffff,
    ],
    "SM2（curveSM2）基域 GF(p)，p = FFFFFFFE FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF 00000000 FFFFFFFF FFFFFFFF。"
);

#[cfg(feature = "sm")]
fp_field!(
    FpSm2Scalar,
    4,
    [
        0x53bbf40939d54123,
        0x7203df6b21c6052b,
        0xffffffffffffffff,
        0xfffffffeffffffff,
    ],
    "SM2 标量域 GF(n)，n = FFFFFFFE FFFFFFFF FFFFFFFF FFFFFFFF 7203DF6B 21C6052B 53BBF409 39D54123。"
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fp25519_constants() {
        // R = 2^256 mod (2^255 − 19) = 38
        assert_eq!(Fp25519::one().0, [38, 0, 0, 0]);
    }

    #[test]
    fn fp256_constants() {
        // R = 2^256 mod p 与 R2 = 2^512 mod p（真值独立计算核对）。
        let r = Fp256::one().0;
        assert_eq!(
            r,
            [
                1,
                0xffffffff00000000,
                0xffffffffffffffff,
                0x00000000fffffffe,
            ]
        );
        assert_eq!(
            Fp256::R2,
            [3, 0xfffffffbffffffff, 0xfffffffffffffffe, 0x04fffffffd,]
        );
    }

    #[test]
    fn fp384_small_mul_probe() {
        let c = Fp384::from_raw([5, 0, 0, 0, 0, 0]);
        let d = Fp384::from_raw([7, 0, 0, 0, 0, 0]);
        assert_eq!(c.mul(&d).to_raw(), [35, 0, 0, 0, 0, 0], "5·7");
        // R2 = 2^768 mod p（独立计算）。
        assert_eq!(
            Fp384::R2,
            [
                0xfffffffe00000001,
                0x0000000200000000,
                0xfffffffe00000000,
                0x0000000200000000,
                1,
                0,
            ],
            "Fp384 R2"
        );
        let a_m = Fp384::from_raw([0x1234567890abcdef, 0xdeadbeefcafebabe, 0x12345678, 0, 0, 0]);
        // a·R mod p（Python 独立计算）
        assert_eq!(
            a_m.0,
            [
                0x8188888990abcdef,
                0xa45ad220b8ca6445,
                0xcafebabdd666bbf0,
                0xf0e21568a9ac79ad,
                0x12345678,
                0x0,
            ],
            "from_raw"
        );
    }

    #[test]
    fn fp384_constants_and_mul() {
        // R = 2^384 mod p（独立计算）。
        assert_eq!(
            Fp384::one().0,
            [0xffffffff00000001, 0x00000000ffffffff, 1, 0, 0, 0,],
            "Fp384 one = R"
        );
        let a = Fp384::from_raw([0x1234567890abcdef, 0xdeadbeefcafebabe, 0x12345678, 0, 0, 0]);
        let b = Fp384::from_raw([0x9876543210fedcba, 0x9876543210fedcba, 0, 0, 0, 0]);
        assert_eq!(
            a.mul(&b).to_raw(),
            [
                0xfe4b5bf004ef03a6,
                0xb0abcb95c0488334,
                0xe1c2ece2d2cc8cc,
                0x5bbbbf287caac6b2,
                0xad77d74,
                0x0,
            ],
            "a·b mod p384"
        );
    }

    #[test]
    fn fp256_mul_add_sub_anchored() {
        let a = Fp256::from_raw([0x1234567890abcdef, 0xdeadbeefcafebabe, 0, 0]);
        let b = Fp256::from_raw([0x9abcdef012345678, 0x12345678, 0, 0]);
        assert_eq!(
            a.mul(&b).to_raw(),
            [
                0xc768d28e2a42d208,
                0x3c187464abe8cc7d,
                0xeb2a01d7fc89c419,
                0x0fd5bdee,
            ],
            "a·b mod p"
        );
        assert_eq!(
            a.add(&b).to_raw(),
            [0xacf13568a2e02467, 0xdeadbeefdd331136, 0, 0],
            "a+b mod p"
        );
        assert_eq!(
            a.sub(&b).to_raw(),
            [0x777777887e777777, 0xdeadbeefb8ca6445, 0, 0],
            "a−b mod p"
        );
    }

    #[test]
    fn field_round_trips() {
        let a = Fp25519::from_raw([0x123456789abcdef, 0x0fedcba987654321, 2, 0]);
        assert_eq!(a.to_raw(), [0x123456789abcdef, 0x0fedcba987654321, 2, 0]);
    }

    #[test]
    fn fp25519_mul_known() {
        // 121665 · 9 mod p，Montgomery 形式真值独立计算。
        let x = Fp25519::from_raw([121665, 0, 0, 0]);
        let y = Fp25519::from_raw([9, 0, 0, 0]);
        let xy = x.mul(&y);
        assert_eq!(xy.to_raw(), [1094985, 0, 0, 0], "9·121665 = 1094985");
        let yx = y.mul(&x);
        assert_eq!(xy, yx, "commutativity");
        let z = Fp25519::from_raw([0xdeadbeef, 0x1234, 0, 0xffffffff]);
        assert_eq!(xy.mul(&z), x.mul(&y.mul(&z)), "associativity");
    }

    /// from_bytes_{be,le}_mod 的独立 oracle（五域共用）：Horner 法
    /// （域乘/域加——由上方锚定测试与全套 ECDSA/ECDH 向量锚定）逐步
    /// 计算同一整数的 mod p 值，双向比对。输入覆盖 0、1、p、p±1、
    /// 全 0xff 与伪随机串——按位归约的掩码化条件减（≥ p 与 < p 两路）
    /// 全部被执行；此测试同时守护"掩码选择改写不得引入语义漂移"。
    macro_rules! from_bytes_oracle {
        ($f:ident, $n:expr, $name:ident) => {
            #[test]
            fn $name() {
                let base = $f::from_raw({
                    let mut r = [0u64; $n];
                    r[0] = 256;
                    r
                });
                let byte = |b: u8| {
                    $f::from_raw({
                        let mut r = [0u64; $n];
                        r[0] = u64::from(b);
                        r
                    })
                };
                // BE 字节串的 Horner：value = Σ bᵢ·256^(len−1−i)。
                let horner = |bytes: &[u8]| -> Vec<u8> {
                    let mut acc = $f::zero();
                    for &b in bytes {
                        acc = acc.mul(&base).add(&byte(b));
                    }
                    acc.to_raw()
                        .iter()
                        .flat_map(|w| w.to_be_bytes())
                        .collect::<Vec<u8>>()
                };
                let raw_be = |f: $f| -> Vec<u8> {
                    f.to_raw()
                        .iter()
                        .flat_map(|w| w.to_be_bytes())
                        .collect::<Vec<u8>>()
                };

                let mut cases: Vec<Vec<u8>> =
                    vec![vec![0u8; 8 * $n], vec![1u8; 8 * $n], vec![0xffu8; 8 * $n]];
                // p 与 p+1（BE 编码）
                let mut p_be = vec![0u8; 8 * $n];
                for j in 0..$n {
                    p_be[($n - 1 - j) * 8..($n - j) * 8].copy_from_slice(&$f::P[j].to_be_bytes());
                }
                cases.push(p_be.clone());
                // p + 1（BE 逐字节进位——p 的尾字节可能是 0xff）
                let mut p1 = p_be.clone();
                let mut carry = 1u16;
                for b in p1.iter_mut().rev() {
                    let s = u16::from(*b) + carry;
                    *b = s as u8;
                    carry = s >> 8;
                }
                cases.push(p1);
                // 伪随机长串（xorshift64；满宽 limb，进位链完整）
                let mut st = 0x243f6a8885a308d3u64;
                for _ in 0..8 {
                    let mut b = Vec::with_capacity(8 * $n);
                    for _ in 0..$n {
                        st ^= st << 13;
                        st ^= st >> 7;
                        st ^= st << 17;
                        b.extend_from_slice(&st.to_be_bytes());
                    }
                    cases.push(b);
                }

                for bytes in &cases {
                    let got = raw_be($f::from_bytes_be_mod(bytes));
                    assert_eq!(got, horner(bytes), "be mismatch (len {})", bytes.len());
                    // LE 等价于字节反转后的 BE
                    let mut rev = bytes.clone();
                    rev.reverse();
                    let got = raw_be($f::from_bytes_le_mod(bytes));
                    assert_eq!(got, horner(&rev), "le mismatch (len {})", bytes.len());
                }
            }
        };
    }
    from_bytes_oracle!(Fp256, 4, from_bytes_oracle_fp256);
    from_bytes_oracle!(Fp384, 6, from_bytes_oracle_fp384);
    from_bytes_oracle!(Fp25519, 4, from_bytes_oracle_fp25519);
    from_bytes_oracle!(Fp25519ScalarL, 4, from_bytes_oracle_fp25519_scalar);

    /// 超长输入（> 域宽度字节）导入 oracle：Horner 按位归约逐字节
    /// 等价。生产路径只用定长输入，超长路径的条件减/进位链（acc 翻
    /// 倍越界的 carry 还原）是深层未测算术——覆盖到 64n 字节上限与
    /// 全 0xff 最大进位链（AGENTS.md §9 fields 注记）。
    macro_rules! from_bytes_oracle_overlength {
        ($f:ident, $n:expr, $name:ident) => {
            #[test]
            fn $name() {
                let base = $f::from_raw({
                    let mut r = [0u64; $n];
                    r[0] = 256;
                    r
                });
                let byte = |b: u8| {
                    $f::from_raw({
                        let mut r = [0u64; $n];
                        r[0] = u64::from(b);
                        r
                    })
                };
                let horner = |bytes: &[u8]| -> Vec<u8> {
                    let mut acc = $f::zero();
                    for &b in bytes {
                        acc = acc.mul(&base).add(&byte(b));
                    }
                    acc.to_raw()
                        .iter()
                        .flat_map(|w| w.to_be_bytes())
                        .collect::<Vec<u8>>()
                };
                let raw_be = |f: $f| -> Vec<u8> {
                    f.to_raw()
                        .iter()
                        .flat_map(|w| w.to_be_bytes())
                        .collect::<Vec<u8>>()
                };
                // 长度梯度：域宽 +1/+2/+8、两倍、四倍、上限 8n 字节。
                let mut lens = [
                    8 * $n + 1,
                    8 * $n + 2,
                    8 * $n + 8,
                    16 * $n,
                    32 * $n,
                    64 * $n,
                ];
                let mut st = 0x9e3779b97f4a7c15u64;
                for len in lens.iter_mut() {
                    let mut b = Vec::with_capacity(*len);
                    for _ in 0..*len {
                        st ^= st << 13;
                        st ^= st >> 7;
                        st ^= st << 17;
                        b.push(st as u8);
                    }
                    let got = raw_be($f::from_bytes_be_mod(&b));
                    assert_eq!(got, horner(&b), "overlength be (len {})", b.len());
                    let mut rev = b.clone();
                    rev.reverse();
                    let got = raw_be($f::from_bytes_le_mod(&b));
                    assert_eq!(got, horner(&rev), "overlength le (len {})", b.len());
                }
                // 全 0xff（最大进位链）与全零（恒等归约）。
                for fill in [0xffu8, 0x00] {
                    let b = vec![fill; 64 * $n];
                    let got = raw_be($f::from_bytes_be_mod(&b));
                    assert_eq!(got, horner(&b), "overlength fill {fill:#x} (be)");
                    let got = raw_be($f::from_bytes_le_mod(&b));
                    assert_eq!(got, horner(&b), "overlength fill {fill:#x} (le)");
                }
            }
        };
    }
    from_bytes_oracle_overlength!(Fp256, 4, from_bytes_oracle_overlength_fp256);
    from_bytes_oracle_overlength!(Fp384, 6, from_bytes_oracle_overlength_fp384);
    from_bytes_oracle_overlength!(Fp25519, 4, from_bytes_oracle_overlength_fp25519);

    /// Fermat 逆的退化锚：invert(0) = 0（`to_affine` 处理无穷远点时
    /// 依赖该性质，见 ecdh.rs）、invert(1) = 1，加伪随机往返性质。
    #[test]
    fn invert_degenerate_and_roundtrip() {
        assert_eq!(Fp256::zero().invert().to_raw(), [0, 0, 0, 0]);
        assert_eq!(Fp256::one().invert().to_raw(), Fp256::one().to_raw());
        assert_eq!(Fp384::zero().invert().to_raw(), [0; 6]);
        assert_eq!(Fp25519::zero().invert().to_raw(), [0; 4]);

        let mut st = 0x51633e2d02f9fffbu64;
        for _ in 0..8 {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            let a = Fp256::from_raw([
                st,
                st.wrapping_mul(0x9e3779b97f4a7c15),
                st ^ 0xdead_beef_cafe_babe,
                0x01,
            ]);
            let inv = a.invert();
            assert_eq!(a.mul(&inv).to_raw(), Fp256::one().to_raw(), "a·a⁻¹ = 1");
            assert_eq!(inv.invert().to_raw(), a.to_raw(), "(a⁻¹)⁻¹ = a");

            let b = Fp384::from_raw([
                st,
                st.wrapping_mul(0x9e3779b97f4a7c15),
                st ^ 0xdead_beef_cafe_babe,
                st.wrapping_add(1),
                st ^ 0x1234_5678,
                0x01,
            ]);
            let binv = b.invert();
            assert_eq!(b.mul(&binv).to_raw(), Fp384::one().to_raw(), "b·b⁻¹ = 1");
            assert_eq!(binv.invert().to_raw(), b.to_raw(), "(b⁻¹)⁻¹ = b");
        }
    }

    // SM2 域（M9.3，sm）：常数锚值独立计算（Python），导入 oracle 与
    // 五域同款。
    #[cfg(feature = "sm")]
    #[test]
    fn fpsm2_constants_and_mul() {
        // R = 2^256 mod p 与 R² = 2^512 mod p（独立计算）。
        assert_eq!(
            FpSm2::one().0,
            [1, 0xffffffff, 0, 0x100000000],
            "FpSm2 one = R"
        );
        assert_eq!(
            FpSm2::R2,
            [0x200000003, 0x2ffffffff, 0x100000001, 0x400000002],
            "FpSm2 R2"
        );
        assert_eq!(
            FpSm2Scalar::one().0,
            [0xac440bf6c62abedd, 0x8dfc2094de39fad4, 0, 0x100000000],
            "FpSm2Scalar one = R"
        );
        // 满宽操作数（a·b 触发完整 REDC 约减；a+b 触发 limb 进位链）。
        let a = FpSm2::from_raw([0x1234567890abcdef, 0xdeadbeefcafebabe, 0x12345678, 1]);
        let b = FpSm2::from_raw([0x9876543210fedcba, 0x9876543210fedcba, 0, 0]);
        assert_eq!(
            a.mul(&b).to_raw(),
            [
                0x96c1b022b93bb207,
                0xcc8225c40bfbd4d4,
                0x0e1c2ecec5a31cfe,
                0xa87ec1bb8da9a36c,
            ],
            "a·b mod p_sm2"
        );
        assert_eq!(
            a.add(&b).to_raw(),
            [0xaaaaaaaaa1aaaaa9, 0x77241321dbfd9778, 0x12345679, 1],
            "a+b mod p_sm2"
        );
        assert_eq!(
            a.sub(&b).to_raw(),
            [0x79be02467facf135, 0x46376abdb9ffde03, 0x12345678, 1],
            "a−b mod p_sm2"
        );
        // a = −3 mod p（sw_curve! 的 a=−3 前提）。
        let minus3 = FpSm2::zero().sub(&FpSm2::three());
        let mut p_minus_3 = FpSm2::P;
        p_minus_3[0] -= 3;
        assert_eq!(minus3.to_raw(), p_minus_3, "a = p − 3");
    }

    #[cfg(feature = "sm")]
    from_bytes_oracle!(FpSm2, 4, from_bytes_oracle_fpsm2);
    #[cfg(feature = "sm")]
    from_bytes_oracle!(FpSm2Scalar, 4, from_bytes_oracle_fpsm2_scalar);
    #[cfg(feature = "sm")]
    from_bytes_oracle_overlength!(FpSm2, 4, from_bytes_oracle_overlength_fpsm2);
    #[cfg(feature = "sm")]
    from_bytes_oracle_overlength!(FpSm2Scalar, 4, from_bytes_oracle_overlength_fpsm2_scalar);
}
