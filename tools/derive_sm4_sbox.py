#!/usr/bin/env python3
"""推导 SM4 S-box 的代数结构：S(x) = A(x^-1 mod p)，找出 p 与仿射 A。

S-box 权威表直接从 crates/ferritls-core/src/sm4.rs 读取（与官方
GB/T 32907 逐字节核对过的表）。穷举全部 8 次不可约多项式；对每个
p 计算逆元表 I（I(0)=0），由基向量像推导仿射矩阵 M 与常数 c
（A(y) = M·y ⊕ c，LSB=bit0），再对全部 256 输入验证 S(x)==A(I(x))。
命中后输出折叠约减关系（x^8..x^14）与仿射的平面 XOR 表达式，供
sm4 位切片电路使用。

运行：python3 tools/derive_sm4_sbox.py
"""
import functools
import pathlib
import re

src = pathlib.Path(__file__).resolve().parent.parent / "crates/ferritls-core/src/sm4.rs"
m = re.search(r"const SBOX: \[u8; 256\] = \[(.*?)\];", src.read_text(), re.S)
SBOX = [int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})", m.group(1))]
assert len(SBOX) == 256 and len(set(SBOX)) == 256, "SBOX 必须是双射"


def gf_mul(a, b, p):
    r = 0
    while b:
        if b & 1:
            r ^= a
        b >>= 1
        a <<= 1
        if a & 0x100:
            a ^= p
    return r


def poly_mod(a, b):
    while b and a.bit_length() >= b.bit_length():
        a ^= b << (a.bit_length() - b.bit_length())
    return a


def irreducible(p):
    def xpow(n):
        r, base = 1, 2
        while n:
            if n & 1:
                r = gf_mul(r, base, p)
            base = gf_mul(base, base, p)
            n >>= 1
        return r
    # 8 次不可约判据：x^256 ≡ x 且 gcd(x^16 ⊕ x, p) = 1
    return xpow(256) == 2 and poly_mod(xpow(16) ^ 2, p) == 1


def inv_table(p):
    inv = [0] * 256
    for x in range(1, 256):
        for y in range(1, 256):
            if gf_mul(x, y, p) == 1:
                inv[x] = y
                break
    return inv


def affine_apply(y, cols, c):
    return functools.reduce(
        lambda a, i: a ^ (cols[i] if (y >> i) & 1 else 0), range(8), c
    )


def rev8(x):
    r = 0
    for i in range(8):
        r = (r << 1) | ((x >> i) & 1)
    return r


def is_affine_inv(g, inv):
    """g(y) == A(inv(y)) 对某仿射 A？由基像推导并全量验证。"""
    A = [g[inv[y]] for y in range(256)]
    c = A[0]
    cols = [A[1 << i] ^ c for i in range(8)]
    if all(affine_apply(y, cols, c) == A[y] for y in range(256)):
        return cols, c
    return None


hits = []
polys = [p for p in range(0x100, 0x200) if irreducible(p)]
for p in polys:
    inv = inv_table(p)
    # 形态 1：S(x) = A(inv(x ⊕ cB))（输入 XOR 常数搜索）
    for cB in range(256):
        g = [SBOX[y ^ cB] for y in range(256)]
        r = is_affine_inv(g, inv)
        if r:
            hits.append((p, ("xor", cB), r))
    # 形态 2：S(x) = A(inv(rev(x) ⊕ cB))（输入位反序 + 常数）
    for cB in range(256):
        g = [SBOX[rev8(y) ^ cB] for y in range(256)]
        r = is_affine_inv(g, inv)
        if r:
            hits.append((p, ("rev+xor", cB), r))
    # 形态 3：S(x) = A(inv(α·x))（输入域乘常数，线性映射）
    for alpha in range(1, 256):
        g = [SBOX[gf_mul(y, alpha, p)] for y in range(256)]
        r = is_affine_inv(g, inv)
        if r:
            hits.append((p, ("mul", alpha), r))
    # 形态 4：S(x) = A(inv(α·rev(x)))
    for alpha in range(1, 256):
        g = [SBOX[gf_mul(rev8(y), alpha, p)] for y in range(256)]
        r = is_affine_inv(g, inv)
        if r:
            hits.append((p, ("rev+mul", alpha), r))
    # 形态 5：Frobenius 输入 x ↦ x^(2^k)（线性）× 域乘 × rev
    for k in range(1, 8):
        frob = [1] * 256
        for y in range(256):
            v = y
            for _ in range(k):
                v = gf_mul(v, v, p)
            frob[y] = v
        for alpha in range(1, 256):
            g = [SBOX[gf_mul(frob[y], alpha, p)] for y in range(256)]
            r = is_affine_inv(g, inv)
            if r:
                hits.append((p, ("frob", k, alpha), r))
            g = [SBOX[gf_mul(frob[rev8(y)], alpha, p)] for y in range(256)]
            r = is_affine_inv(g, inv)
            if r:
                hits.append((p, ("rev+frob", k, alpha), r))

for p, form, (cols, c) in hits:
    print(f"多项式 p = 0x{p:03x}  输入形态 {form}")
    print(f"仿射常数 c = 0x{c:02x}")
    print("仿射（s_i = XOR of inv 平面，LSB=bit0）:")
    for i, col in enumerate(cols):
        terms = [f"inv[{j}]" for j in range(8) if (col >> j) & 1]
        const = " ^ !0" if (c >> i) & 1 else ""
        print(f"  s{i} = " + " ^ ".join(terms) + const)
    print("折叠约减（x^k 的低 8 位系数集）:")
    for k in range(8, 15):
        v = poly_mod(1 << k, p)
        print(f"  x^{k} -> {[j for j in range(8) if (v >> j) & 1]}")
    print()

if not hits:
    print("无命中：需要更一般的输入仿射（矩阵）搜索")

# ---------------------------------------------------------------------------
# 差分谱判据（仿射不变量）：判定 SM4 S-box 是否仿射等价于域逆元。
# 逆元函数 inv_p 的差分均匀度为 4，谱为「255 行各 (2×127, 4×1)」。
# 若 SM4 谱与之相同 → 存在 S = A∘inv_p∘B（一般仿射 A,B），即位切片
# 代数 S-box 在理论上可行（与 AES 同路线）；显式分解的求解是独立任务。
# ---------------------------------------------------------------------------
import collections


def diff_spectrum(f):
    hist = collections.Counter()
    for d in range(1, 256):
        cnt = collections.Counter(f[x] ^ f[x ^ d] for x in range(256))
        hist[tuple(sorted(cnt.values()))] += 1
    return hist


sm4_spec = diff_spectrum(SBOX)
inv_spec = diff_spectrum(inv_table(0x11B))
print("\n差分谱判据（仿射不变量）:")
print("  SM4 谱 == 逆元谱:", sm4_spec == inv_spec)
if sm4_spec == inv_spec:
    print("  → SM4 S-box 仿射等价于 GF(2^8) 逆元；位切片代数 S-box 可行。")
    print("  → 显式分解已由 tools/derive_sm4_affine_sat.py（CryptoMiniSat")
    print("    电路编码）求出：p=0x1F5, x0=117, cA=0xD3，见")
    print("    tools/sm4_sbox_decomp.json；电路生成 tools/gen_sm4_bitslice.py。")
for k, v in sm4_spec.items():
    print(f"  SM4 差分谱: {k[:3]}...{k[-3:]} × {v} 行")

