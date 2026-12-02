//! SM4 分组密码（GB/T 32907-2016 / ISO/IEC 18033-3:2010/Amd 1）。
//!
//! `sm` feature（默认关闭，见 docs/SM.md）；**非 FIPS 批准**。
//! RFC 8998 商密套件的记录层 AEAD（SM4-GCM/CCM，M9.2）建立在它之上。
//!
//! 结构：128 bit 块 / 128 bit 密钥 / 32 轮非平衡 Feistel。
//! 轮函数 F(X0,X1,X2,X3,rk) = X0 ⊕ T(X1 ⊕ X2 ⊕ X3 ⊕ rk)，
//! T = L ∘ τ（τ 为 4 路并行 S-box，L(B) = B ⊕ (B≪2) ⊕ (B≪10) ⊕
//! (B≪18) ⊕ (B≪24)）；密钥扩展用 T' = L' ∘ τ（L'(B) = B ⊕
//! (B≪13) ⊕ (B≪23)）。**输出反序**（Y = X35‖X34‖X33‖X32）；
//! 解密同构、轮密钥逆序。
//!
//! 常数时间纪律（AGENTS §5.1/§5.2，AES 同款）：S-box 经**掩码全扫描**
//! （`tau`，256 项遍历 + 相等掩码选择，访问模式与输入无关），
//! 禁止以秘密为索引查表。轮密钥 `ZeroizeOnDrop`。
//!
//! 无 ops 分发：SM4 暂无硬件后端排期，软件直连（ARCHITECTURE §4
//! 规则 5——不预写无用 trait）。`encrypt_ctr_batch` 语义与 AES 同构
//! （低 32 位大端递增），供 GCM/CCM 引擎消费；≥64 块走位切片代数
//! S-box 批路径（`ctr_bitslice`，GF(2^8) 逆元电路，零查表），余块
//! 走标量——单块热点（CCM CBC-MAC、GCM J0/tag）保持标量（AES 单块
//! 先例，AGENTS §9）。
//!
//! 向量：GB/T 32907-2016 附录 A.1（单块 + 全部 32 轮密钥）/A.2
//! （10⁶ 次迭代）与 gmbz.org.cn 官方 PDF 原文逐字节核对；RFC 8998
//! 附录 A 的 AEAD 向量见 `tests/sm4.rs`（溯源 docs/VECTOR-PROVENANCE.md）。

use zeroize::Zeroize;

/// SM4 S-box（GB/T 32907-2016 §6.2，2026-11-27 与官方 PDF 逐行核对）。
const SBOX: [u8; 256] = [
    0xd6, 0x90, 0xe9, 0xfe, 0xcc, 0xe1, 0x3d, 0xb7, 0x16, 0xb6, 0x14, 0xc2, 0x28, 0xfb, 0x2c, 0x05,
    0x2b, 0x67, 0x9a, 0x76, 0x2a, 0xbe, 0x04, 0xc3, 0xaa, 0x44, 0x13, 0x26, 0x49, 0x86, 0x06, 0x99,
    0x9c, 0x42, 0x50, 0xf4, 0x91, 0xef, 0x98, 0x7a, 0x33, 0x54, 0x0b, 0x43, 0xed, 0xcf, 0xac, 0x62,
    0xe4, 0xb3, 0x1c, 0xa9, 0xc9, 0x08, 0xe8, 0x95, 0x80, 0xdf, 0x94, 0xfa, 0x75, 0x8f, 0x3f, 0xa6,
    0x47, 0x07, 0xa7, 0xfc, 0xf3, 0x73, 0x17, 0xba, 0x83, 0x59, 0x3c, 0x19, 0xe6, 0x85, 0x4f, 0xa8,
    0x68, 0x6b, 0x81, 0xb2, 0x71, 0x64, 0xda, 0x8b, 0xf8, 0xeb, 0x0f, 0x4b, 0x70, 0x56, 0x9d, 0x35,
    0x1e, 0x24, 0x0e, 0x5e, 0x63, 0x58, 0xd1, 0xa2, 0x25, 0x22, 0x7c, 0x3b, 0x01, 0x21, 0x78, 0x87,
    0xd4, 0x00, 0x46, 0x57, 0x9f, 0xd3, 0x27, 0x52, 0x4c, 0x36, 0x02, 0xe7, 0xa0, 0xc4, 0xc8, 0x9e,
    0xea, 0xbf, 0x8a, 0xd2, 0x40, 0xc7, 0x38, 0xb5, 0xa3, 0xf7, 0xf2, 0xce, 0xf9, 0x61, 0x15, 0xa1,
    0xe0, 0xae, 0x5d, 0xa4, 0x9b, 0x34, 0x1a, 0x55, 0xad, 0x93, 0x32, 0x30, 0xf5, 0x8c, 0xb1, 0xe3,
    0x1d, 0xf6, 0xe2, 0x2e, 0x82, 0x66, 0xca, 0x60, 0xc0, 0x29, 0x23, 0xab, 0x0d, 0x53, 0x4e, 0x6f,
    0xd5, 0xdb, 0x37, 0x45, 0xde, 0xfd, 0x8e, 0x2f, 0x03, 0xff, 0x6a, 0x72, 0x6d, 0x6c, 0x5b, 0x51,
    0x8d, 0x1b, 0xaf, 0x92, 0xbb, 0xdd, 0xbc, 0x7f, 0x11, 0xd9, 0x5c, 0x41, 0x1f, 0x10, 0x5a, 0xd8,
    0x0a, 0xc1, 0x31, 0x88, 0xa5, 0xcd, 0x7b, 0xbd, 0x2d, 0x74, 0xd0, 0x12, 0xb8, 0xe5, 0xb4, 0xb0,
    0x89, 0x69, 0x97, 0x4a, 0x0c, 0x96, 0x77, 0x7e, 0x65, 0xb9, 0xf1, 0x09, 0xc5, 0x6e, 0xc6, 0x84,
    0x18, 0xf0, 0x7d, 0xec, 0x3a, 0xdc, 0x4d, 0x20, 0x79, 0xee, 0x5f, 0x3e, 0xd7, 0xcb, 0x39, 0x48,
];

/// 系统参数 FK（GB/T 32907-2016 §7.3）。
const FK: [u32; 4] = [0xa3b1bac6, 0x56aa3350, 0x677d9197, 0xb27022dc];

/// 固定参数 CK：ck_{i,j} = (4i + j) × 7 mod 256（官方公式，编译期生成；
/// 与 PDF §7.3 所列 32 值一致，tests/sm4.rs 以官方首轮密钥锚定）。
const CK: [u32; 32] = {
    let mut ck = [0u32; 32];
    let mut i = 0;
    while i < 32 {
        let mut w = 0u32;
        let mut j = 0;
        while j < 4 {
            w = (w << 8) | (((4 * i + j) * 7) % 256) as u32;
            j += 1;
        }
        ck[i] = w;
        i += 1;
    }
    ck
};

/// 非线性变换 τ：4 路并行 S-box，**掩码全扫描**（一次 256 项遍历
/// 同时服务 4 字节，同 aes.rs `sub_bytes` 的 ct 形态与向量化形状）。
/// 访问模式与输入无关——无秘密索引查表（AGENTS §5.1）。
#[inline]
fn tau(a: u32) -> u32 {
    let bytes = a.to_be_bytes();
    let mut acc = [0u8; 4];
    for (i, &entry) in SBOX.iter().enumerate() {
        let idx = i as u8;
        for (o, &x) in acc.iter_mut().zip(bytes.iter()) {
            let eq = ((x == idx) as u8).wrapping_neg();
            *o |= entry & eq;
        }
    }
    u32::from_be_bytes(acc)
}

/// 线性变换 L（加密轮）：B ⊕ (B≪2) ⊕ (B≪10) ⊕ (B≪18) ⊕ (B≪24)。
#[inline]
fn l(b: u32) -> u32 {
    b ^ b.rotate_left(2) ^ b.rotate_left(10) ^ b.rotate_left(18) ^ b.rotate_left(24)
}

/// 线性变换 L'（密钥扩展）：B ⊕ (B≪13) ⊕ (B≪23)。
#[inline]
fn l_prime(b: u32) -> u32 {
    b ^ b.rotate_left(13) ^ b.rotate_left(23)
}

/// 轮变换 T = L ∘ τ。
#[inline]
fn t(x: u32) -> u32 {
    l(tau(x))
}

/// 密钥扩展变换 T' = L' ∘ τ。
#[inline]
fn t_prime(x: u32) -> u32 {
    l_prime(tau(x))
}

/// SM4 实例（密钥 Drop 时零化）。
#[derive(Clone)]
pub struct Sm4 {
    /// 轮密钥 rk0..rk31（秘密材料）。
    rk: [u32; 32],
}

impl Sm4 {
    /// 密钥字节数。
    pub const KEY_LEN: usize = 16;
    /// 块字节数。
    pub const BLOCK_LEN: usize = 16;

    /// 展开密钥（GB/T 32907-2016 §7.3）：K_i = MK_i ⊕ FK_i，
    /// rk_i = K_{i+4} = K_i ⊕ T'(K_{i+1} ⊕ K_{i+2} ⊕ K_{i+3} ⊕ CK_i)。
    pub fn new(key: &[u8; 16]) -> Self {
        let mut k = [0u32; 36];
        for i in 0..4 {
            k[i] = u32::from_be_bytes([key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]])
                ^ FK[i];
        }
        let mut rk = [0u32; 32];
        for i in 0..32 {
            k[i + 4] = k[i] ^ t_prime(k[i + 1] ^ k[i + 2] ^ k[i + 3] ^ CK[i]);
            rk[i] = k[i + 4];
        }
        k.zeroize(); // 中间密钥调度（K0..K35）不留在栈上
        Self { rk }
    }

    /// 就地加密一个块（32 轮迭代 + 反序输出）。
    ///
    /// `inline(always)`：τ 的掩码扫描在不同内联上下文里 LLVM 决策
    /// 漂移（独立符号降为 cmp/cmov 慢 5×）——强制内联让 CCM CBC-MAC
    /// 与 CTR 标量尾块都拿到向量化形态（2026-12-02 实测）。
    #[inline(always)]
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        let [mut x0, mut x1, mut x2, mut x3] = words(block);
        for &rk in &self.rk {
            let next = x0 ^ t(x1 ^ x2 ^ x3 ^ rk);
            x0 = x1;
            x1 = x2;
            x2 = x3;
            x3 = next;
        }
        // 反序变换 R：(Y0,Y1,Y2,Y3) = (X35,X34,X33,X32)。
        put_words(block, [x3, x2, x1, x0]);
    }

    /// 就地解密一个块（同构，轮密钥逆序；GB/T 32907-2016 §7.2）。
    pub fn decrypt_block(&self, block: &mut [u8; 16]) {
        let [mut x0, mut x1, mut x2, mut x3] = words(block);
        for &rk in self.rk.iter().rev() {
            let next = x0 ^ t(x1 ^ x2 ^ x3 ^ rk);
            x0 = x1;
            x1 = x2;
            x2 = x3;
            x3 = next;
        }
        put_words(block, [x3, x2, x1, x0]);
    }

    /// 批量加密计数器块：以 `base` 为第 0 块，加密「base 低 32 位 + i」
    /// （i = 0..n）共 n（≤ [`crate::aes::CTR_BATCH_BLOCKS`]）个块，
    /// 每块 16 字节密钥流写入 `out`。语义与 AES 同构（GCM/CCM 引擎
    /// 共用）；仅加密方向。≥64 块走位切片代数 S-box 批路径
    /// （`ctr_bitslice`，零查表），余块（<64）走逐块标量——分发只
    /// 依赖公开 n；标量路径是永久回退与 oracle 基线。
    pub(crate) fn encrypt_ctr_batch(&self, base: [u8; 16], n: usize, out: &mut [u8]) {
        debug_assert!(n > 0 && n <= crate::aes::CTR_BATCH_BLOCKS && out.len() >= n * 16);
        let mut ctr = u32::from_be_bytes([base[12], base[13], base[14], base[15]]);
        #[cfg(feature = "simd")]
        let cap = 512usize;
        #[cfg(not(feature = "simd"))]
        let cap = 64usize;
        let mut done = 0;
        while n - done >= 64 {
            let take = (n - done).min(cap);
            let mut b = base;
            b[12..16].copy_from_slice(&ctr.to_be_bytes());
            ctr_bitslice::encrypt_batch(&self.rk, b, take, &mut out[done * 16..(done + take) * 16]);
            ctr = ctr.wrapping_add(take as u32);
            done += take;
        }
        for i in done..n {
            let mut b = base;
            b[12..16].copy_from_slice(&ctr.to_be_bytes());
            self.encrypt_block(&mut b);
            out[i * 16..(i + 1) * 16].copy_from_slice(&b);
            ctr = ctr.wrapping_add(1);
        }
    }
}

impl Drop for Sm4 {
    fn drop(&mut self) {
        self.rk.zeroize();
    }
}

impl std::fmt::Debug for Sm4 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Sm4")
    }
}

/// 块 → 4 个大端字。
fn words(block: &[u8; 16]) -> [u32; 4] {
    let mut w = [0u32; 4];
    for (i, wi) in w.iter_mut().enumerate() {
        *wi = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    w
}

/// 4 个大端字 → 块。
fn put_words(block: &mut [u8; 16], w: [u32; 4]) {
    for (i, wi) in w.iter().enumerate() {
        block[i * 4..i * 4 + 4].copy_from_slice(&wi.to_be_bytes());
    }
}

/// 位切片批量 CTR（代数 S-box，零查表；标量 u64 档 + `simd` 宽档）。
///
/// SM4 S-box 仿射等价于 GF(2^8) 逆元（差分谱判据，docs/SM.md §5.4）：
/// `S(x) = N·inv_p(M·(x ⊕ x0)) ⊕ cA`，p=0x1F5，分解由 SAT 求解
/// （tools/derive_sm4_sbox.py + CryptoMiniSat），电路由
/// tools/gen_sm4_bitslice.py 生成并经全 256 输入穷举对照。逆元用
/// x^254 加法链（4 乘 + 9 平方，同 aes.rs），乘法/平方为多项式基
/// 卷积 + 折叠约减（p=0x1F5）——**全程零秘密下标查表、零秘密相关
/// 控制流**（AGENTS §5.1），替代 256 项掩码扫描。
///
/// 布局：`Plane` 承载一批块在同一字节位置同一比特上的并行值；
/// u64 = 64 块/批（标量档，simd 关亦可用），`Simd<u64, L>` = 64·L
/// 块/批（simd 档）。状态 st\[4w+j\] = 字 w 的字节 j（j=0 为 MSB）。
/// 轮函数 Feistel：t = x1⊕x2⊕x3⊕rk → 4 字节 S-box → L 变换 →
/// x0⊕= → 字轮转。L 变换按字比特平面（wp\[p\] = 字 bit p，LSB=0）：
/// lp\[p\] = wp\[p\]⊕wp\[p−2\]⊕wp\[p−10\]⊕wp\[p−18\]⊕wp\[p−24\]（mod 32）。
/// 正确性由 `encrypt_ctr_batch_matches_scalar` oracle 守护（含边界）。
mod ctr_bitslice {
    use core::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign, BitXor, BitXorAssign, Not};
    #[cfg(feature = "simd")]
    use std::simd::Simd;

    /// 位平面元素（同 aes.rs 形态）：u64 = 64 块；Simd<u64,L> = 64·L 块。
    trait Plane:
        Copy
        + BitAnd<Output = Self>
        + BitOr<Output = Self>
        + BitXor<Output = Self>
        + Not<Output = Self>
        + BitAndAssign
        + BitOrAssign
        + BitXorAssign
    {
        const LANES: usize;
        fn broadcast(x: u64) -> Self;
        fn from_lane_groups(f: impl FnMut(usize) -> u64) -> Self;
        fn to_lane_group(self, e: usize) -> u64;
    }

    impl Plane for u64 {
        const LANES: usize = 64;
        #[inline]
        fn broadcast(x: u64) -> Self {
            x
        }
        #[inline]
        fn from_lane_groups(mut f: impl FnMut(usize) -> u64) -> Self {
            f(0)
        }
        #[inline]
        fn to_lane_group(self, e: usize) -> u64 {
            debug_assert_eq!(e, 0);
            self
        }
    }

    #[cfg(feature = "simd")]
    impl<const L: usize> Plane for Simd<u64, L> {
        const LANES: usize = 64 * L;
        #[inline]
        fn broadcast(x: u64) -> Self {
            Simd::splat(x)
        }
        #[inline]
        fn from_lane_groups(f: impl FnMut(usize) -> u64) -> Self {
            Simd::from_array(core::array::from_fn(f))
        }
        #[inline]
        fn to_lane_group(self, e: usize) -> u64 {
            self.to_array()[e]
        }
    }

    // --- 以下 bs_mul/bs_sq/bs_sbox_sm4 由 tools/gen_sm4_bitslice.py
    // --- 生成（p=0x1F5, x0=117, cA=0xD3），全 256 输入穷举对照通过。

    /// GF(2^8) 位切片乘法（p=0x1F5）：卷积 + 折叠约减。
    #[inline]
    fn bs_mul<P: Plane>(a: &[P; 8], b: &[P; 8]) -> [P; 8] {
        let mut t = [P::broadcast(0); 15];
        for i in 0..8 {
            for j in 0..8 {
                t[i + j] ^= a[i] & b[j];
            }
        }
        [
            t[0] ^ t[8] ^ t[9] ^ t[13],
            t[1] ^ t[9] ^ t[10] ^ t[14],
            t[2] ^ t[8] ^ t[9] ^ t[10] ^ t[11] ^ t[13],
            t[3] ^ t[9] ^ t[10] ^ t[11] ^ t[12] ^ t[14],
            t[4] ^ t[8] ^ t[9] ^ t[10] ^ t[11] ^ t[12],
            t[5] ^ t[8] ^ t[10] ^ t[11] ^ t[12],
            t[6] ^ t[8] ^ t[11] ^ t[12],
            t[7] ^ t[8] ^ t[12],
        ]
    }

    /// GF(2^8) 位切片平方（p=0x1F5）。
    #[inline]
    fn bs_sq<P: Plane>(a: &[P; 8]) -> [P; 8] {
        [
            a[0] ^ a[4],
            a[5] ^ a[7],
            a[1] ^ a[4] ^ a[5],
            a[5] ^ a[6] ^ a[7],
            a[2] ^ a[4] ^ a[5] ^ a[6],
            a[4] ^ a[5] ^ a[6],
            a[3] ^ a[4] ^ a[6],
            a[4] ^ a[6],
        ]
    }

    /// 位切片 SM4 S-box：输入仿射 → x^254 逆元 → 输出仿射。
    #[inline]
    fn bs_sbox_sm4<P: Plane>(x: &mut [P; 8]) {
        // 输入仿射 y = M·(x ⊕ x0)
        let y = [
            (x[3] ^ x[4]) ^ P::broadcast(!0),
            (x[1] ^ x[3] ^ x[4] ^ x[5] ^ x[6] ^ x[7]) ^ P::broadcast(!0),
            x[2] ^ x[4] ^ x[5] ^ x[6] ^ x[7],
            (x[0] ^ x[2] ^ x[3] ^ x[6] ^ x[7]) ^ P::broadcast(!0),
            x[0] ^ x[2] ^ x[7],
            (x[1] ^ x[2] ^ x[3] ^ x[5] ^ x[6] ^ x[7]) ^ P::broadcast(!0),
            (x[5] ^ x[7]) ^ P::broadcast(!0),
            x[2] ^ x[3] ^ x[4] ^ x[7],
        ];
        // 逆元 x^254（4 乘 + 9 平方加法链，同 aes.rs）
        let x2 = bs_sq(&y);
        let x3 = bs_mul(&y, &x2);
        let x6 = bs_sq(&x3);
        let x12 = bs_sq(&x6);
        let x24 = bs_sq(&x12);
        let x48 = bs_sq(&x24);
        let x96 = bs_sq(&x48);
        let x192 = bs_sq(&x96);
        let x4 = bs_sq(&x2);
        let x7 = bs_mul(&x3, &x4);
        let x14 = bs_sq(&x7);
        let t = bs_mul(&x192, &x48);
        let inv = bs_mul(&t, &x14);
        // 输出仿射 s = N·inv ⊕ cA
        *x = [
            (inv[0] ^ inv[1] ^ inv[2] ^ inv[6]) ^ P::broadcast(!0),
            (inv[3] ^ inv[6]) ^ P::broadcast(!0),
            inv[0] ^ inv[2] ^ inv[3] ^ inv[5] ^ inv[6],
            inv[0] ^ inv[3] ^ inv[4] ^ inv[7],
            (inv[0] ^ inv[1] ^ inv[2] ^ inv[3] ^ inv[4] ^ inv[5] ^ inv[7]) ^ P::broadcast(!0),
            inv[2] ^ inv[4] ^ inv[7],
            (inv[0] ^ inv[2] ^ inv[4] ^ inv[6]) ^ P::broadcast(!0),
            (inv[0] ^ inv[2] ^ inv[3] ^ inv[6]) ^ P::broadcast(!0),
        ];
    }

    /// L 变换（字比特平面形态，见模块注释）。tw = 4 字节组（j=0 MSB）。
    #[inline]
    fn l_transform<P: Plane>(tw: &mut [[P; 8]; 4]) {
        let mut wp = [P::broadcast(0); 32];
        for p in 0..32 {
            wp[p] = tw[3 - p / 8][p % 8];
        }
        let mut lp = [P::broadcast(0); 32];
        for p in 0..32 {
            lp[p] = wp[p]
                ^ wp[(p + 30) % 32]
                ^ wp[(p + 22) % 32]
                ^ wp[(p + 14) % 32]
                ^ wp[(p + 8) % 32];
        }
        for j in 0..4 {
            for b in 0..8 {
                tw[j][b] = lp[8 * (3 - j) + b];
            }
        }
    }

    /// 32 轮 Feistel（st\[4w+j\] = 字 w 字节 j；rk 轮密钥 splat-on-use）。
    fn rounds<P: Plane>(st: &mut [[P; 8]; 16], rk: &[u32; 32]) {
        for &rk_r in rk.iter() {
            let rkb = rk_r.to_be_bytes();
            let mut tw = [[P::broadcast(0); 8]; 4];
            for j in 0..4 {
                for b in 0..8 {
                    tw[j][b] = st[4 + j][b]
                        ^ st[8 + j][b]
                        ^ st[12 + j][b]
                        ^ P::broadcast(u64::from((rkb[j] >> b) & 1).wrapping_neg());
                }
            }
            for group in tw.iter_mut() {
                bs_sbox_sm4(group);
            }
            l_transform(&mut tw);
            let mut nx = [[P::broadcast(0); 8]; 4];
            for j in 0..4 {
                for b in 0..8 {
                    nx[j][b] = st[j][b] ^ tw[j][b];
                }
            }
            // 字轮转 (x0,x1,x2,x3) ← (x1,x2,x3,nx)
            for k in 0..12 {
                st[k] = st[k + 4];
            }
            st[12..16].copy_from_slice(&nx);
        }
    }

    /// 加密 n（≤ P::LANES）个连续计数器块，输出 n×16 字节密钥流。
    fn encrypt_group<P: Plane>(rk: &[u32; 32], base: [u8; 16], n: usize, out: &mut [u8]) {
        debug_assert!(n > 0 && n <= P::LANES && out.len() >= n * 16);
        // 装载：前 12 字节跨块常量 → 全 0/全 1 平面。
        let mut st = [[P::broadcast(0); 8]; 16];
        for g in 0..12 {
            for (b, plane) in st[g].iter_mut().enumerate() {
                *plane = P::broadcast(u64::from((base[g] >> b) & 1).wrapping_neg());
            }
        }
        // 计数器低 32 位（大端）按 lane 展开（逐 64-lane 组装配）。
        let ctr0 = u32::from_be_bytes(base[12..16].try_into().unwrap());
        let ng = P::LANES / 64;
        let mut groups = [[[0u64; 8]; 16]; 8];
        for (e, slot) in groups.iter_mut().enumerate().take(ng) {
            for i in 0..64usize {
                let lane = e * 64 + i;
                if lane < n {
                    let ctr = ctr0.wrapping_add(lane as u32).to_be_bytes();
                    for k in 0..4 {
                        for (b, plane) in slot[12 + k].iter_mut().enumerate() {
                            *plane |= u64::from((ctr[k] >> b) & 1) << i;
                        }
                    }
                }
            }
        }
        for g in 12..16 {
            for (b, slot) in st[g].iter_mut().enumerate() {
                *slot = P::from_lane_groups(|e| groups[e][g][b]);
            }
        }

        rounds(&mut st, rk);

        // 提取：反序字输出 Y = X35‖X34‖X33‖X32 → 输出字节 g 取自
        // st\[4*(3−g/4) + g%4\]。
        for e in 0..ng {
            let grp = st.map(|g8| {
                let mut a = [0u64; 8];
                for (s, p) in a.iter_mut().zip(g8.iter()) {
                    *s = p.to_lane_group(e);
                }
                a
            });
            for i in 0..64usize {
                let lane = e * 64 + i;
                if lane >= n {
                    continue;
                }
                for g in 0..16 {
                    let src = 4 * (3 - g / 4) + g % 4;
                    let mut byte = 0u8;
                    for (b, plane) in grp[src].iter().enumerate() {
                        byte |= (((plane >> i) & 1) as u8) << b;
                    }
                    out[lane * 16 + g] = byte;
                }
            }
        }
    }

    /// 档位分发（公开 n）：64/128/256/512 块取最小浪费平面档。
    pub(super) fn encrypt_batch(rk: &[u32; 32], base: [u8; 16], n: usize, out: &mut [u8]) {
        #[cfg(feature = "simd")]
        {
            if n <= 64 {
                encrypt_group::<u64>(rk, base, n, out);
            } else if n <= 128 {
                encrypt_group::<Simd<u64, 2>>(rk, base, n, out);
            } else if n <= 256 {
                encrypt_group::<Simd<u64, 4>>(rk, base, n, out);
            } else {
                encrypt_group::<Simd<u64, 8>>(rk, base, n, out);
            }
        }
        #[cfg(not(feature = "simd"))]
        encrypt_group::<u64>(rk, base, n, out);
    }

    /// 全 256 输入穷举：bs_sbox_sm4 == 官方 SBOX（电路代数守护，
    /// 改折叠常数/仿射必跑）。单 lane 承载一个字节值。
    #[cfg(test)]
    mod tests {
        use super::super::SBOX;
        use super::*;

        #[test]
        fn bs_sbox_sm4_exhaustive() {
            for x in 0..256u32 {
                let mut planes = [0u64; 8];
                for (b, p) in planes.iter_mut().enumerate() {
                    *p = u64::from((x >> b) & 1);
                }
                bs_sbox_sm4(&mut planes);
                let mut out = 0u32;
                for (b, p) in planes.iter().enumerate() {
                    out |= ((p & 1) as u32) << b;
                }
                assert_eq!(out as u8, SBOX[x as usize], "sbox({x})");
            }
        }
    }
}

/// `encrypt_ctr_batch` == 逐块标量 oracle（计数器低 32 位大端递增，
/// 与 AES 同构语义）；覆盖批量边界。simd 档另测宽批。
#[cfg(test)]
mod ctr_batch_tests {
    use super::*;

    #[test]
    fn encrypt_ctr_batch_matches_scalar() {
        let key: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let sm4 = Sm4::new(&key);
        let base: [u8; 16] = [
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0xff, 0xff,
            0xff, 0xfd,
        ];

        #[cfg_attr(not(feature = "simd"), allow(unused_mut))]
        let mut sizes = vec![1usize, 2, 17, 63, 64];
        #[cfg(feature = "simd")]
        sizes.extend([65, 127, 128, 129, 255, 256, 257, 511, 512]);

        for n in sizes {
            let mut batch = vec![0u8; n * 16];
            sm4.encrypt_ctr_batch(base, n, &mut batch);
            // 独立 oracle：逐块加密 base 低 32 位 + i（含回绕）。
            let mut ctr = u32::from_be_bytes([base[12], base[13], base[14], base[15]]);
            for i in 0..n {
                let mut b = base;
                b[12..16].copy_from_slice(&ctr.to_be_bytes());
                sm4.encrypt_block(&mut b);
                assert_eq!(&batch[i * 16..(i + 1) * 16], &b, "batch n={n} block {i}");
                ctr = ctr.wrapping_add(1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// GB/T 32907-2016 附录 A.1 官方全部 32 轮密钥（与 PDF 原文逐字节
    /// 核对，2026-11-27）——密钥扩展（FK/CK/T'）的独立锚。
    #[test]
    fn key_expansion_matches_official_round_keys() {
        let key = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ];
        let sm4 = Sm4::new(&key);
        let official: [u32; 32] = [
            0xF12186F9, 0x41662B61, 0x5A6AB19A, 0x7BA92077, 0x367360F4, 0x776A0C61, 0xB6BB89B3,
            0x24763151, 0xA520307C, 0xB7584DBD, 0xC30753ED, 0x7EE55B57, 0x6988608C, 0x30D895B7,
            0x44BA14AF, 0x104495A1, 0xD120B428, 0x73B55FA3, 0xCC874966, 0x92244439, 0xE89E641F,
            0x98CA015A, 0xC7159060, 0x99E1FD2E, 0xB79BD80C, 0x1D2115B0, 0x0E228AEB, 0xF1780C81,
            0x428D3654, 0x62293496, 0x01CF72E5, 0x9124A012,
        ];
        assert_eq!(sm4.rk, official);
    }

    /// S-box 锚：Sbox(EF) = 84（PDF §6.2 注记示例；τ 为 4 路并行，
    /// 四字节同输入 EF 时输出 84848484）+ 全表双射性。
    #[test]
    fn sbox_official_anchor_and_permutation() {
        assert_eq!(tau(0xefef_efef), 0x8484_8484);
        let mut seen = [false; 256];
        for (i, &v) in SBOX.iter().enumerate() {
            assert!(!seen[v as usize], "S-box not a permutation at {i}");
            seen[v as usize] = true;
        }
    }

    /// 加解密往返（任意密钥/块）。
    #[test]
    fn encrypt_decrypt_roundtrip() {
        let mut seed = 0x1234_5678u32;
        for _ in 0..64 {
            let mut key = [0u8; 16];
            let mut block = [0u8; 16];
            for b in key.iter_mut().chain(block.iter_mut()) {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                *b = seed as u8;
            }
            let sm4 = Sm4::new(&key);
            let original = block;
            sm4.encrypt_block(&mut block);
            assert_ne!(block, original);
            sm4.decrypt_block(&mut block);
            assert_eq!(block, original);
        }
    }
}
