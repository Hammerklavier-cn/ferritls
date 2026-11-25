//! AES-CCM 的 AES-NI kernel（除进入点 trampoline 外全部安全代码）。
//!
//! 与 core 软件引擎逐语义对齐（RFC 3610 数据流：B0‖格式化 AAD‖明文
//! 的 CBC-MAC → CTR keystream（A_1 起）→ 标签 = truncate(T ⊕ S0, M)），
//! 仅替换执行原语：
//!
//! - CBC-MAC：`AESENC` 链（块间串行依赖，逐块加密）；
//! - CTR：4 块交错 `AESENC` 链——独立计数器块并行推进，隐藏轮函数
//!   延迟（串行链每块 ~10 轮 × 4 周期延迟；4 路交错吞吐接近发射宽度）；
//! - 密钥扩展：复用 [`crate::gcm`] 的 `AESKEYGENASSIST` 展开。
//!
//! M（`tag_len`）构造期固定（公开类型保证 `tag_out` 长度恰为 M）；
//! nonce 长度 7..=13 与长度域由公开类型校验后分发，kernel 按公开
//! 长度处理，无秘密条件分支/访存。标签**比较**不在本模块——core
//! 公开类型经 `ct::verify_tag` 完成（后端只算不比，同 GCM 分工）。
//!
//! `#[target_feature]` 纪律同 [`crate::gcm`]：kernel 标 feature 并
//! 直调 intrinsic，unsafe 只在进入点 trampoline（token 证明 CPU）。

use core::arch::x86_64::{__m128i, _mm_aesenc_si128, _mm_aesenclast_si128, _mm_xor_si128};
use ferritls_core::ops::AeadCcm;

use crate::gcm::{aes_encrypt_vec, aes_encrypt_vec_v, expand_128, expand_256, load_keys};
use crate::raw;
use crate::token::AesNi;

/// AES-CCM 执行核心。`N` = 轮密钥个数（AES-128: 11；AES-256: 15）。
///
/// 密钥材料在 Drop 时零化；随实例携带一份 [`AesNi`] 能力证明。
pub(crate) struct NiCcm<const N: usize> {
    tok: AesNi,
    round_keys: [[u8; 16]; N],
    /// 标签长度 M（构造期固定；B0 的 M' 字段与截断都依赖它）。
    tag_len: usize,
}

impl<const N: usize> Drop for NiCcm<N> {
    fn drop(&mut self) {
        self.round_keys.fill([0u8; 16]);
    }
}

impl<const N: usize> std::fmt::Debug for NiCcm<N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NiCcm")
    }
}

impl NiCcm<11> {
    /// 以 128 位密钥构造（密钥扩展）。
    #[allow(unsafe_code)]
    pub(crate) fn new(tok: &AesNi, key: &[u8; 16], tag_len: usize) -> Self {
        // SAFETY: 进入 feature kernel 前，aes 已由 tok 证明（token
        // 只能经运行时探测构造；探测含 aes+pclmulqdq，本 kernel 只用 aes）。
        let round_keys = unsafe { expand_128(key) };
        Self {
            tok: *tok,
            round_keys,
            tag_len,
        }
    }
}

impl NiCcm<15> {
    /// 以 256 位密钥构造（语义同 [`NiCcm::<11>::new`]）。
    #[allow(unsafe_code)]
    pub(crate) fn new(tok: &AesNi, key: &[u8; 32], tag_len: usize) -> Self {
        // SAFETY: 同 [`NiCcm::<11>::new`]——tok 证明 CPU 支持。
        let round_keys = unsafe { expand_256(key) };
        Self {
            tok: *tok,
            round_keys,
            tag_len,
        }
    }
}

impl<const N: usize> NiCcm<N> {
    /// 加密：`buf` 明文进出密文，M 字节标签写入 `tag_out`。
    #[allow(unsafe_code)]
    fn seal_kernel(&self, nonce: &[u8], aad: &[u8], buf: &mut [u8], tag_out: &mut [u8]) {
        // SAFETY: self.tok 证明 CPU 支持（token 只能经运行时探测构造）。
        unsafe { seal_hw(&self.round_keys, self.tag_len, nonce, aad, buf, tag_out) }
    }

    /// 解密：`buf` 密文进出明文，返回**计算出的** M 字节标签。
    /// 比较由 core 公开类型完成。
    #[allow(unsafe_code)]
    fn open_kernel(&self, nonce: &[u8], aad: &[u8], buf: &mut [u8], tag_out: &mut [u8]) {
        // SAFETY: 同 [`NiCcm::seal_kernel`]。
        unsafe { open_hw(&self.round_keys, self.tag_len, nonce, aad, buf, tag_out) }
    }
}

impl<const N: usize> AeadCcm for NiCcm<N> {
    fn seal(&self, nonce: &[u8], aad: &[u8], buf: &mut [u8], tag_out: &mut [u8]) {
        self.seal_kernel(nonce, aad, buf, tag_out);
    }

    fn open_compute_tag(&self, nonce: &[u8], aad: &[u8], buf: &mut [u8], tag_out: &mut [u8]) {
        self.open_kernel(nonce, aad, buf, tag_out);
    }

    fn clone_box(&self) -> Box<dyn AeadCcm> {
        Box::new(NiCcm {
            tok: self.tok,
            round_keys: self.round_keys,
            tag_len: self.tag_len,
        })
    }
}

// —— feature 上下文的执行核心（性能关键，见模块文档） ——

/// seal kernel：CBC-MAC（明文）→ S0 → CTR keystream → 标签。
#[target_feature(enable = "aes")]
fn seal_hw<const N: usize>(
    round_keys: &[[u8; 16]; N],
    tag_len: usize,
    nonce: &[u8],
    aad: &[u8],
    buf: &mut [u8],
    tag_out: &mut [u8],
) {
    let keys = load_keys(round_keys);
    let l = 15 - nonce.len();
    let t = cbc_mac(&keys, nonce, l, tag_len, aad, buf);
    let s0 = aes_encrypt_vec(&keys, ctr_raw(nonce, l, 0));
    xor_keystream(&keys, nonce, l, 1, buf);
    write_tag(t, s0, tag_len, tag_out);
}

/// open kernel：CTR 解密先行，CBC-MAC 覆盖解出的明文。
#[target_feature(enable = "aes")]
fn open_hw<const N: usize>(
    round_keys: &[[u8; 16]; N],
    tag_len: usize,
    nonce: &[u8],
    aad: &[u8],
    buf: &mut [u8],
    tag_out: &mut [u8],
) {
    let keys = load_keys(round_keys);
    let l = 15 - nonce.len();
    xor_keystream(&keys, nonce, l, 1, buf);
    let t = cbc_mac(&keys, nonce, l, tag_len, aad, buf);
    let s0 = aes_encrypt_vec(&keys, ctr_raw(nonce, l, 0));
    write_tag(t, s0, tag_len, tag_out);
}

/// 标签 = truncate(T ⊕ S0, M)（RFC 3610 §2.5；逐字节异或后截断）。
#[inline]
fn write_tag(t: __m128i, s0: __m128i, tag_len: usize, tag_out: &mut [u8]) {
    let t = raw::storeu(t);
    let s0 = raw::storeu(s0);
    for ((o, a), b) in tag_out.iter_mut().zip(t).zip(s0) {
        *o = a ^ b;
    }
    debug_assert_eq!(tag_out.len(), tag_len);
}

/// CBC-MAC over B0 || 格式化 AAD || 明文（各自补齐到 16 字节块）。
/// 返回向量形态的 T（避免 store→load 回环）。
#[inline]
#[target_feature(enable = "aes")]
fn cbc_mac(
    keys: &[__m128i],
    nonce: &[u8],
    l: usize,
    tag_len: usize,
    aad: &[u8],
    pt: &[u8],
) -> __m128i {
    // B0: flags || nonce || 明文长度（L 字节 BE）。
    let mut b0 = [0u8; 16];
    b0[0] = b0_flags(tag_len, !aad.is_empty(), l);
    b0[1..1 + nonce.len()].copy_from_slice(nonce);
    let plen = pt.len() as u64;
    for i in 0..l {
        b0[16 - l + i] = (plen >> (8 * (l - 1 - i))) as u8;
    }
    let mut t = aes_encrypt_vec(keys, b0);

    // AAD 段：2 字节长度 + 数据，独立补齐到 16 字节边界
    //（与 core 引擎同语义：AAD 与 payload 各自补齐）。
    if !aad.is_empty() {
        let mut first = [0u8; 16];
        first[..2].copy_from_slice(&(aad.len() as u16).to_be_bytes());
        let n = aad.len().min(14);
        first[2..2 + n].copy_from_slice(&aad[..n]);
        t = aes_encrypt_vec_v(keys, _mm_xor_si128(t, raw::loadu(&first)));
        for chunk in aad[n..].chunks(16) {
            let mut block = [0u8; 16];
            block[..chunk.len()].copy_from_slice(chunk);
            t = aes_encrypt_vec_v(keys, _mm_xor_si128(t, raw::loadu(&block)));
        }
    }

    for chunk in pt.chunks(16) {
        let mut block = [0u8; 16];
        block[..chunk.len()].copy_from_slice(chunk);
        t = aes_encrypt_vec_v(keys, _mm_xor_si128(t, raw::loadu(&block)));
    }
    t
}

/// CTR keystream 异或覆盖 `data`：A_i = (L−1) || nonce || counter，
/// counter 从 `start` 起。整 64 字节段走 4 块交错加密（隐藏 AESENC
/// 延迟），尾段逐块。计数器推进只依赖公开长度。
#[inline]
#[target_feature(enable = "aes")]
fn xor_keystream(keys: &[__m128i], nonce: &[u8], l: usize, start: u32, data: &mut [u8]) {
    let mut counter = start;
    let (chunks, rem) = data.as_chunks_mut::<64>();
    for chunk in chunks {
        let ks = aes_encrypt_4(
            keys,
            [
                raw::loadu(&ctr_raw(nonce, l, counter)),
                raw::loadu(&ctr_raw(nonce, l, counter.wrapping_add(1))),
                raw::loadu(&ctr_raw(nonce, l, counter.wrapping_add(2))),
                raw::loadu(&ctr_raw(nonce, l, counter.wrapping_add(3))),
            ],
        );
        let (blocks, tail) = chunk.as_chunks_mut::<16>();
        debug_assert!(tail.is_empty());
        for (b, k) in blocks.iter_mut().zip(ks) {
            let v = _mm_xor_si128(raw::loadu(b), k);
            raw::store_into(b, v);
        }
        counter = counter.wrapping_add(4);
    }
    for chunk in rem.chunks_mut(16) {
        let ks = raw::storeu(aes_encrypt_vec(keys, ctr_raw(nonce, l, counter)));
        for (o, k) in chunk.iter_mut().zip(ks) {
            *o ^= k;
        }
        counter = counter.wrapping_add(1);
    }
}

/// 4 个独立块的交错 AES 加密（同一轮密钥链上 4 路并行，OOO 重叠
/// 各块的 AESENC 延迟）。
#[inline]
#[target_feature(enable = "aes")]
fn aes_encrypt_4(keys: &[__m128i], blocks: [__m128i; 4]) -> [__m128i; 4] {
    let mut x = [
        _mm_xor_si128(blocks[0], keys[0]),
        _mm_xor_si128(blocks[1], keys[0]),
        _mm_xor_si128(blocks[2], keys[0]),
        _mm_xor_si128(blocks[3], keys[0]),
    ];
    for k in &keys[1..keys.len() - 1] {
        x[0] = _mm_aesenc_si128(x[0], *k);
        x[1] = _mm_aesenc_si128(x[1], *k);
        x[2] = _mm_aesenc_si128(x[2], *k);
        x[3] = _mm_aesenc_si128(x[3], *k);
    }
    let last = keys[keys.len() - 1];
    [
        _mm_aesenclast_si128(x[0], last),
        _mm_aesenclast_si128(x[1], last),
        _mm_aesenclast_si128(x[2], last),
        _mm_aesenclast_si128(x[3], last),
    ]
}

// —— RFC 3610 块格式（纯标量；与 core 软件引擎相同的语义） ——

/// B0 首字节 flags：64·Adata + 8·M' + L'（RFC 3610 §2.2）。
fn b0_flags(tag_len: usize, has_aad: bool, l: usize) -> u8 {
    ((((tag_len - 2) / 2) << 3) | (u8::from(has_aad) << 6) as usize | (l - 1)) as u8
}

/// 原始 CTR 块（未加密）：A_i = (L−1) || nonce || counter（L 字节 BE）。
fn ctr_raw(nonce: &[u8], l: usize, counter: u32) -> [u8; 16] {
    debug_assert!(1 + nonce.len() + l == 16);
    let mut block = [0u8; 16];
    block[0] = l as u8 - 1;
    block[1..1 + nonce.len()].copy_from_slice(nonce);
    let ctr = counter as u64;
    for i in 0..l {
        block[16 - l + i] = (ctr >> (8 * (l - 1 - i))) as u8;
    }
    block
}

// —— 安装时的上电 KAT ——

/// 安装前 KAT：AES-128/256 M=16（与 core 自检同源的固定答案，
/// python-cryptography/OpenSSL 生成，见 core `selftest.rs`）+
/// RFC 3610 §8 Packet Vector #1（M=8、L=2、带 AAD 的官方向量，
/// 覆盖截断路径）。失败返回
/// [`Error::SelfTestFailed`](ferritls_core::Error::SelfTestFailed)。
pub(crate) fn power_up_kat(tok: &AesNi) -> Result<(), ferritls_core::Error> {
    const NONCE13: [u8; 13] = [
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c,
    ];
    kat_case(
        &NiCcm::<11>::new(
            tok,
            &[
                0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d,
                0x4e, 0x4f,
            ],
            16,
        ),
        &NONCE13,
        b"",
        b"self-test ccm kat",
        &hexb("3ad513e817d5856336618bde3f40ee2f1e49d1edba f43fec4b9fae8cc75d388098"),
        "aes-128-ccm",
    )?;
    kat_case(
        &NiCcm::<15>::new(
            tok,
            &[
                0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d,
                0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b,
                0x5c, 0x5d, 0x5e, 0x5f,
            ],
            16,
        ),
        &NONCE13,
        b"",
        b"self-test ccm kat",
        &hexb("131633fa4c20d488aabd3268a879943a589116a496 48e7c8401580d0befaa8fa91"),
        "aes-256-ccm",
    )?;
    // RFC 3610 §8 Packet Vector #1（M=8, L=2, AAD=8 B, msg=23 B）。
    kat_case(
        &NiCcm::<11>::new(tok, &hex16("c0c1c2c3c4c5c6c7c8c9cacbcccdcecf"), 8),
        &hexb("00000003020100a0a1a2a3a4a5"),
        &hexb("0001020304050607"),
        &hexb("08090a0b0c0d0e0f101112131415161718191a1b1c1d1e"),
        &hexb("588c979a61c663d2f066d0c2c0f989806d5f6b61dac38417e8d12cfdf926e0"),
        "aes-128-ccm-8",
    )
}

/// KAT 单 case：seal 输出（密文‖标签）与期望逐字节比对 + open 方向
/// 标签回算与明文恢复（比较在 core 语义中完成，此处仅验证计算一致性）。
fn kat_case<const N: usize>(
    ccm: &NiCcm<N>,
    nonce: &[u8],
    aad: &[u8],
    pt: &[u8],
    expected: &[u8],
    what: &'static str,
) -> Result<(), ferritls_core::Error> {
    let tag_len = ccm.tag_len;
    let mut buf = pt.to_vec();
    let mut tag = vec![0u8; tag_len];
    ccm.seal_kernel(nonce, aad, &mut buf, &mut tag);
    buf.extend_from_slice(&tag);
    if buf != expected {
        return Err(ferritls_core::Error::SelfTestFailed(what));
    }
    let (ct, tag_bytes) = buf.split_at(buf.len() - tag_len);
    let mut ct_buf = ct.to_vec();
    let mut computed = vec![0u8; tag_len];
    ccm.open_kernel(nonce, aad, &mut ct_buf, &mut computed);
    if computed != tag_bytes || ct_buf != pt {
        return Err(ferritls_core::Error::SelfTestFailed(what));
    }
    Ok(())
}

// —— hex 小工具（KAT 常量用） ——

fn hexb(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).expect("valid hex"))
        .collect()
}

fn hex16(s: &str) -> [u8; 16] {
    hexb(s).try_into().expect("16 bytes")
}
