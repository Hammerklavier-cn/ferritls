#!/usr/bin/env python3
"""由 SM4 仿射分解 (p, M, N, x0, cA) 生成位切片 S-box Rust 代码。

S(x) = N·inv_p(M·(x ⊕ x0)) ⊕ cA。生成：
- 折叠约减常数（x^8..x^14 mod p）→ bs_mul/bs_sq/bs_xtime 的平面 XOR；
- bs_sbox_sm4：输入仿射 B → x^254 逆元加法链 → 输出仿射 A。
 plane i = 字节 bit i（LSB=0），与 aes.rs 位切片约定一致。
用法：python3 gen_sm4_bitslice.py <decomp.json>  （打印 Rust 片段）
"""
import json
import sys


def poly_mod(a, b):
    while b and a.bit_length() >= b.bit_length():
        a ^= b << (a.bit_length() - b.bit_length())
    return a


def folds(p):
    f = {}
    for k in range(8, 15):
        v = poly_mod(1 << k, p)
        f[k] = [j for j in range(8) if (v >> j) & 1]
    return f


def mv(A, v):
    o = 0
    for i in range(8):
        b = 0
        for j in range(8):
            b ^= A[i][j] & ((v >> j) & 1)
        o |= b << i
    return o


def emit(decomp):
    p = decomp["p"]
    M, N = decomp["M"], decomp["N"]
    x0, cA = decomp["x0"], decomp["cA"]
    f = folds(p)
    L = []
    L.append(f"// 由 tools/gen_sm4_bitslice.py 生成（分解 p=0x{p:03x}, x0={x0}, cA=0x{cA:02x}）。")
    L.append(f"// S(x) = N·inv_p(M·(x ⊕ x0)) ⊕ cA；plane i = bit i（LSB=0）。")
    # bs_mul
    L.append("fn bs_mul<P: Plane>(a: &[P; 8], b: &[P; 8]) -> [P; 8] {")
    L.append("    let mut t = [P::broadcast(0); 15];")
    L.append("    for i in 0..8 { for j in 0..8 { t[i + j] ^= a[i] & b[j]; } }")
    L.append("    [")
    for k in range(8):
        terms = [f"t[{k}]"]
        for m in range(8, 15):
            if k in f[m]:
                terms.append(f"t[{m}]")
        L.append("        " + " ^ ".join(terms) + ",")
    L.append("    ]")
    L.append("}")
    # bs_sq
    L.append("fn bs_sq<P: Plane>(a: &[P; 8]) -> [P; 8] {")
    L.append("    [")
    for k in range(8):
        terms = []
        if k % 2 == 0 and k // 2 < 4:
            terms.append(f"a[{k//2}]")
        for i, m in ((4, 8), (5, 10), (6, 12), (7, 14)):
            if k in f[m]:
                terms.append(f"a[{i}]")
        L.append("        " + (" ^ ".join(terms) if terms else "P::broadcast(0)") + ",")
    L.append("    ]")
    L.append("}")
    # bs_xtime
    L.append("fn bs_xtime<P: Plane>(a: &[P; 8]) -> [P; 8] {")
    L.append("    [")
    for k in range(8):
        terms = []
        if k >= 1:
            terms.append(f"a[{k-1}]")
        if k in f[8]:
            terms.append("a[7]")
        L.append("        " + (" ^ ".join(terms) if terms else "P::broadcast(0)") + ",")
    L.append("    ]")
    L.append("}")
    # bs_sbox_sm4
    Bx0 = mv(M, x0)
    L.append("fn bs_sbox_sm4<P: Plane>(x: &mut [P; 8]) {")
    L.append("    // 输入仿射 y = M·(x ⊕ x0)")
    L.append("    let y = [")
    for i in range(8):
        terms = [f"x[{j}]" for j in range(8) if M[i][j]]
        expr = " ^ ".join(terms) if terms else "P::broadcast(0)"
        if (Bx0 >> i) & 1:
            expr = f"({expr}) ^ P::broadcast(!0)"
        L.append(f"        {expr},")
    L.append("    ];")
    L.append("    // 逆元 x^254（4 乘 + 9 平方加法链，同 aes.rs）")
    L.append("    let x2 = bs_sq(&y);")
    L.append("    let x3 = bs_mul(&y, &x2);")
    L.append("    let x6 = bs_sq(&x3);")
    L.append("    let x12 = bs_sq(&x6);")
    L.append("    let x24 = bs_sq(&x12);")
    L.append("    let x48 = bs_sq(&x24);")
    L.append("    let x96 = bs_sq(&x48);")
    L.append("    let x192 = bs_sq(&x96);")
    L.append("    let x4 = bs_sq(&x2);")
    L.append("    let x7 = bs_mul(&x3, &x4);")
    L.append("    let x14 = bs_sq(&x7);")
    L.append("    let t = bs_mul(&x192, &x48);")
    L.append("    let inv = bs_mul(&t, &x14);")
    L.append("    // 输出仿射 s = N·inv ⊕ cA")
    L.append("    let s = [")
    for i in range(8):
        terms = [f"inv[{j}]" for j in range(8) if N[i][j]]
        expr = " ^ ".join(terms) if terms else "P::broadcast(0)"
        if (cA >> i) & 1:
            expr = f"({expr}) ^ P::broadcast(!0)"
        L.append(f"        {expr},")
    L.append("    ];")
    L.append("    *x = s;")
    L.append("}")
    return "\n".join(L)


if __name__ == "__main__":
    decomp = json.load(open(sys.argv[1]))
    print(emit(decomp))
