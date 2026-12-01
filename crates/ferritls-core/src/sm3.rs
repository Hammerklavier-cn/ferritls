//! SM3 密码杂凑算法（GB/T 32905-2016 / ISO/IEC 10118-3:2018）。
//!
//! `sm` feature（默认关闭，见 docs/SM.md）；**非 FIPS 批准**——
//! 上电自检不覆盖，批准模式套件清单不含（同 ChaCha20/Ed25519 口径）。
//! RFC 8998（TLS 1.3 商密套件）的转录哈希与 HMAC/HKDF-SM3 建立在
//! 它之上（M9.4 适配层消费）。
//!
//! 结构：Merkle–Damgård，64 字节块 / 256 bit 状态 / 64 轮，填充与
//! SHA-256 同形（0x80 + 零 + 64 位大端比特长度）；**链值更新是异或**
//! （V(i+1) = ABCDEFGH ⊕ V(i)，SHA-2 是模加——勿混）。消息扩展
//! W\[0..68) 经 P1 置换，W'\[j\] = W\[j\] ⊕ W\[j+4\]；轮函数前 16 轮用
//! FF/GG 的异或形态与 T = 0x79cc4519，后 48 轮用多数/选择形态与
//! T = 0x7a879d8a。
//!
//! 无 ops 分发：SM3 暂无硬件后端排期，软件直连（ARCHITECTURE §4
//! 规则 5——不预写无用 trait）。轮索引 j 是公开量，分支不依赖秘密
//! （哈希状态经 HMAC 吸收秘密时亦然，同 SHA-2 口径）。
//!
//! 向量：GB/T 32905-2016 官方示例（"abc"、"abcd"×16）+ 独立 Python
//! 参照生成并经自编译 OpenSSL 3.5.5 交叉核对的派生向量
//! （`tests/sm3.rs` + `tests/vectors/sm/sm3_vectors.json`，溯源见
//! docs/VECTOR-PROVENANCE.md）。

use zeroize::Zeroize;

const IV: [u32; 8] = [
    0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600, 0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e,
];

/// SM3 摘要器（流式）。
#[derive(Clone)]
pub struct Sm3 {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total: u64,
}

impl Sm3 {
    /// 摘要输出字节数。
    pub const OUTPUT_LEN: usize = 32;
    /// 压缩函数块字节数。
    pub const BLOCK_LEN: usize = 64;

    /// 创建新的摘要器。
    pub fn new() -> Self {
        Self {
            h: IV,
            buf: [0; 64],
            buf_len: 0,
            total: 0,
        }
    }

    /// 吸入数据。可多次调用。
    pub fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                compress(&mut self.h, &block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            compress(&mut self.h, &block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    /// 结束并输出摘要。消耗 `self`；内部状态（h/缓冲）随 `Drop` 零化
    /// （流可能吸收过秘密，同 `Sha256` 口径）。
    ///
    /// 填充直接写入缓冲（0x80、零、64 位大端长度），与 SHA-256 同形；
    /// 0x80 放不进本块时本块补零压掉、长度单独成块。
    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..].fill(0);
            let block = self.buf;
            compress(&mut self.h, &block);
            self.buf = [0u8; 64];
        } else {
            self.buf[self.buf_len..56].fill(0);
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        compress(&mut self.h, &block);

        let mut out = [0u8; 32];
        for (i, w) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    /// 一次性摘要便捷函数。
    pub fn one_shot(data: &[u8]) -> [u8; 32] {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }
}

impl Default for Sm3 {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Sm3 {
    fn drop(&mut self) {
        // 链值与缓冲可能吸收过秘密（HMAC 密钥块经 update 进入内层/
        // 外层链）——终值提取后零化，Clone 出的每个副本独立零化。
        self.h.zeroize();
        self.buf.zeroize();
    }
}

/// P0 置换（压缩轮 E 更新）：X ⊕ (X ≪ 9) ⊕ (X ≪ 17)。
fn p0(x: u32) -> u32 {
    x ^ x.rotate_left(9) ^ x.rotate_left(17)
}

/// P1 置换（消息扩展）：X ⊕ (X ≪ 15) ⊕ (X ≪ 23)。
fn p1(x: u32) -> u32 {
    x ^ x.rotate_left(15) ^ x.rotate_left(23)
}

/// 布尔函数 FF：j < 16 异或，j ≥ 16 多数。j 为公开轮索引。
fn ff(j: usize, x: u32, y: u32, z: u32) -> u32 {
    if j < 16 {
        x ^ y ^ z
    } else {
        (x & y) | (x & z) | (y & z)
    }
}

/// 布尔函数 GG：j < 16 异或，j ≥ 16 选择。j 为公开轮索引。
fn gg(j: usize, x: u32, y: u32, z: u32) -> u32 {
    if j < 16 {
        x ^ y ^ z
    } else {
        (x & y) | (!x & z)
    }
}

fn compress(h: &mut [u32; 8], block: &[u8; 64]) {
    // 消息扩展：W[0..16) 大端装载，W[16..68) 经 P1 递推。
    let mut w = [0u32; 68];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for j in 16..68 {
        w[j] = p1(w[j - 16] ^ w[j - 9] ^ w[j - 3].rotate_left(15))
            ^ w[j - 13].rotate_left(7)
            ^ w[j - 6];
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
    for j in 0..64usize {
        let t: u32 = if j < 16 { 0x79cc4519 } else { 0x7a879d8a };
        let ss1 = a
            .rotate_left(12)
            .wrapping_add(e)
            .wrapping_add(t.rotate_left((j % 32) as u32))
            .rotate_left(7);
        let ss2 = ss1 ^ a.rotate_left(12);
        let tt1 = ff(j, a, b, c)
            .wrapping_add(d)
            .wrapping_add(ss2)
            .wrapping_add(w[j] ^ w[j + 4]);
        let tt2 = gg(j, e, f, g)
            .wrapping_add(hh)
            .wrapping_add(ss1)
            .wrapping_add(w[j]);
        d = c;
        c = b.rotate_left(9);
        b = a;
        a = tt1;
        hh = g;
        g = f.rotate_left(19);
        f = e;
        e = p0(tt2);
    }
    // SM3 链值更新是异或（SHA-2 是模加）。
    h[0] ^= a;
    h[1] ^= b;
    h[2] ^= c;
    h[3] ^= d;
    h[4] ^= e;
    h[5] ^= f;
    h[6] ^= g;
    h[7] ^= hh;
}
