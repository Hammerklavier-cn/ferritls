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
//! （低 32 位大端递增），供 GCM/CCM 引擎消费；`simd` feature 下满
//! L 块组走字节并行掩码全扫描批路径（`ctr_simd`，L 按编译期目标
//! 特性两档），余块走标量——单块热点（CCM CBC-MAC、GCM J0/tag）
//! 保持标量（AES 单块先例，AGENTS §9）。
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
    /// 共用）；仅加密方向。`simd` feature 下满 L 块组走字节并行
    /// 掩码全扫描批路径（`ctr_simd`），余块与小组走逐块标量——
    /// 分发只依赖公开 n；标量路径是永久回退与 oracle 基线。
    pub(crate) fn encrypt_ctr_batch(&self, base: [u8; 16], n: usize, out: &mut [u8]) {
        debug_assert!(n > 0 && n <= crate::aes::CTR_BATCH_BLOCKS && out.len() >= n * 16);
        let mut ctr = u32::from_be_bytes([base[12], base[13], base[14], base[15]]);
        #[cfg(feature = "simd")]
        let done = {
            let groups = n / ctr_simd::L;
            for g in 0..groups {
                ctr_simd::encrypt_group(
                    self,
                    base,
                    ctr,
                    &mut out[g * ctr_simd::L * 16..(g + 1) * ctr_simd::L * 16],
                );
                ctr = ctr.wrapping_add(ctr_simd::L as u32);
            }
            groups * ctr_simd::L
        };
        #[cfg(not(feature = "simd"))]
        let done = 0;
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

/// SIMD 批量 CTR（字节并行掩码全扫描，`simd` feature）。
///
/// 布局：每块 4 个状态字各拆 4 个字节平面，每平面 `Simd<u8, L>`
/// （L 块并行）。τ 保持标量路径的 ct 形态——256 项全扫描 + 相等掩码
/// 选择，访问模式与输入无关（无秘密索引查表，AGENTS §5.1）；L 按
/// 编译期目标特性两档（AVX2/AVX-512 32 / 基线 16——L=64 的 32 KiB
/// 向量表占满 L1 反而回归，Zen4 实测），无运行时分发。线性变换 L
/// 按字节平面展开（下标 mod 4，j=0 为最高字节）：
/// out_j = b_j ⊕ b_{j+3} ⊕ ((b_j⊕b_{j+1}⊕b_{j+2})≪2) ⊕
/// ((b_{j+1}⊕b_{j+2}⊕b_{j+3})≫6)，与 B ⊕ (B≪2) ⊕ (B≪10) ⊕
/// (B≪18) ⊕ (B≪24) 逐位等价。正确性由
/// `encrypt_ctr_batch_matches_scalar` oracle 守护（含 L 边界组）。
#[cfg(feature = "simd")]
mod ctr_simd {
    use super::{SBOX, Sm4};
    use std::simd::{Simd, cmp::SimdPartialEq, num::SimdInt};

    // AVX-512 亦取 32 通道：L=64 的 32 KiB 向量表占满 L1，Zen4 实测
    // 反而回归（GCM 16 KiB 332 vs 277 µs，2026-12-02）；Intel 真
    // 512-bit 硬件上再评估。
    #[cfg(any(target_feature = "avx2", target_feature = "avx512f"))]
    pub(super) const L: usize = 32;
    #[cfg(not(any(target_feature = "avx2", target_feature = "avx512f")))]
    pub(super) const L: usize = 16;

    type B = Simd<u8, L>;

    /// τ 单字节平面：256 项掩码全扫描（ct 形态同标量 `tau`）。
    /// 索引与 S-box 条目预先 splat 成向量表（公开常量表、公开循环
    /// 下标——AGENTS §5.1 允许类），比较/与/或全部走内存操作数，
    /// 避免每项广播序列（SSE2 无 vpbroadcastb，广播是 4 指令）。
    /// 4 个独立累加器打断 OR 依赖链（定槽展开，无动态下标 spill）。
    #[inline]
    fn tau_plane(p: B, idx: &[B; 256], sbox: &[B; 256]) -> B {
        let mut acc0 = B::splat(0);
        let mut acc1 = B::splat(0);
        let mut acc2 = B::splat(0);
        let mut acc3 = B::splat(0);
        let mut i = 0;
        while i < 256 {
            let eq0 = p.simd_eq(idx[i]);
            let eq1 = p.simd_eq(idx[i + 1]);
            let eq2 = p.simd_eq(idx[i + 2]);
            let eq3 = p.simd_eq(idx[i + 3]);
            acc0 |= sbox[i] & eq0.to_simd().cast();
            acc1 |= sbox[i + 1] & eq1.to_simd().cast();
            acc2 |= sbox[i + 2] & eq2.to_simd().cast();
            acc3 |= sbox[i + 3] & eq3.to_simd().cast();
            i += 4;
        }
        acc0 | acc1 | acc2 | acc3
    }

    /// 线性变换 L（字节平面形态，见模块注释）。
    #[inline]
    fn l_planes(x: [B; 4]) -> [B; 4] {
        std::array::from_fn(|j| {
            let b0 = x[j];
            let b1 = x[(j + 1) % 4];
            let b2 = x[(j + 2) % 4];
            let b3 = x[(j + 3) % 4];
            b0 ^ b3 ^ ((b0 ^ b1 ^ b2) << 2u8) ^ ((b1 ^ b2 ^ b3) >> 6u8)
        })
    }

    /// 加密 L 个连续计数器块（低 32 位大端 ctr0..ctr0+L−1，回绕
    /// 语义同标量），输出 L×16 字节密钥流。
    pub(super) fn encrypt_group(sm4: &Sm4, base: [u8; 16], ctr0: u32, out: &mut [u8]) {
        debug_assert!(out.len() >= L * 16);
        // 公开常量向量表：索引 0..255 与 S-box 条目各 splat 一份，
        // 组内 128 次平面扫描共用（构造成本摊销）。
        let idx: [B; 256] = std::array::from_fn(|i| B::splat(i as u8));
        let sbox: [B; 256] = std::array::from_fn(|i| B::splat(SBOX[i]));
        // 初态 = 计数器块：高 12 字节各块相同（splat），低 4 字节按
        // lane 装载 ctr0+i 的大端字节。
        let mut x = [[B::splat(0); 4]; 4];
        for w in 0..3 {
            for j in 0..4 {
                x[w][j] = B::splat(base[w * 4 + j]);
            }
        }
        for (j, plane) in x[3].iter_mut().enumerate() {
            let shift = 24 - 8 * j;
            *plane = B::from_array(std::array::from_fn(|i| {
                (ctr0.wrapping_add(i as u32) >> shift) as u8
            }));
        }
        for r in 0..32 {
            let rk = sm4.rk[r].to_be_bytes();
            let t_in: [B; 4] =
                std::array::from_fn(|j| x[1][j] ^ x[2][j] ^ x[3][j] ^ B::splat(rk[j]));
            let tau_out: [B; 4] = std::array::from_fn(|j| tau_plane(t_in[j], &idx, &sbox));
            let l_out = l_planes(tau_out);
            let next: [B; 4] = std::array::from_fn(|j| x[0][j] ^ l_out[j]);
            x[0] = x[1];
            x[1] = x[2];
            x[2] = x[3];
            x[3] = next;
        }
        // 反序输出：Y = X35‖X34‖X33‖X32（字序 x3,x2,x1,x0）。
        let words = [x[3], x[2], x[1], x[0]];
        let planes: [[u8; L]; 16] = std::array::from_fn(|k| words[k / 4][k % 4].to_array());
        for i in 0..L {
            let mut blk = [0u8; 16];
            for k in 0..16 {
                blk[k] = planes[k][i];
            }
            out[i * 16..(i + 1) * 16].copy_from_slice(&blk);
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
        sizes.extend([
            ctr_simd::L - 1,
            ctr_simd::L,
            ctr_simd::L + 1,
            2 * ctr_simd::L - 1,
            2 * ctr_simd::L,
            2 * ctr_simd::L + 1,
            65,
            128,
            256,
            512,
        ]);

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
