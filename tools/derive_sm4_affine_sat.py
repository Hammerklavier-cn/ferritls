#!/usr/bin/env python3
"""用 CryptoMiniSat 求解 SM4 S-box 的仿射分解 S = A∘inv_p∘B。

未知量：R=N⁻¹（64 bit）、M（64 bit）；单项式 z[i,r,j,m]=R[i,r]∧M[j,m]
（4096 个，AND 门 clauses 强制秩-1）。约束 (R·W(t))·(M·t)=1 (t≠0)
的每个输出位是 z 子集的 XOR = δ_{k0}（CryptoMiniSat 原生 XOR clause）。
W(t)=S(t⊕x0)⊕S(x0)，x0=B⁻¹(0)。求解后验证并输出 M,N,x0,cA。
"""
import numpy as np
import re, pathlib, sys, time
from pysat.solvers import Solver

src = pathlib.Path("crates/ferritls-core/src/sm4.rs").read_text()
m = re.search(r"const SBOX: \[u8; 256\] = \[(.*?)\];", src, re.S)
S = [int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})", m.group(1))]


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
    return xpow(256) == 2 and poly_mod(xpow(16) ^ 2, p) == 1


def inv_table(p):
    inv = [0] * 256
    for x in range(1, 256):
        r, base, n = 1, x, 254
        while n:
            if n & 1:
                r = gf_mul(r, base, p)
            base = gf_mul(base, base, p)
            n >>= 1
        inv[x] = r
    return inv


def bits(x):
    return [(x >> i) & 1 for i in range(8)]


def struct_consts(p):
    c = np.zeros((8, 8, 8), dtype=np.uint8)
    for i in range(8):
        for j in range(8):
            v = poly_mod(1 << (i + j), p)
            for k in range(8):
                c[i][j][k] = (v >> k) & 1
    return c


def mat_inv_gf2(M):
    A = np.concatenate([M, np.eye(8, dtype=np.uint8)], axis=1).astype(np.uint8)
    for col in range(8):
        piv = None
        for r in range(col, 8):
            if A[r, col]:
                piv = r
                break
        if piv is None:
            return None
        A[[col, piv]] = A[[piv, col]]
        for r in range(8):
            if r != col and A[r, col]:
                A[r] ^= A[col]
    return A[:, 8:]


def mv(A, v):
    vb = bits(v)
    o = 0
    for i in range(8):
        b = 0
        for j in range(8):
            b ^= int(A[i][j]) & vb[j]
        o |= b << i
    return o


def verify(M, N, p, x0):
    inv = inv_table(p)
    cA = S[x0]
    return all(mv(N, inv[mv(M, x ^ x0)]) ^ cA == S[x] for x in range(256))


def solve(p, x0, solver="cryptominisat5", tmax=255):
    c = struct_consts(p)
    W = [S[t ^ x0] ^ S[x0] for t in range(256)]
    Wb = [bits(w) for w in W]
    Tb = [bits(t) for t in range(256)]
    # 变量：R(64) M(64)；每 t 的 a_i=R·W(t)、b_j=M·t 中间信号，
    # 以及 64 个 AND 门 C_ij = a_i ∧ b_j。全部小 clause。
    def Rv(i, r):
        return 1 + i * 8 + r
    def Mv(j, m):
        return 65 + j * 8 + m
    base = 129
    def Av(t, i):
        return base + (t - 1) * 80 + i
    def Bv(t, j):
        return base + (t - 1) * 80 + 8 + j
    def Cv(t, i, j):
        return base + (t - 1) * 80 + 16 + i * 8 + j
    with Solver(name=solver) as sv:
        tb = time.time()
        for t in range(1, tmax + 1):
            wr = [r for r in range(8) if Wb[t][r]]
            tm = [m for m in range(8) if Tb[t][m]]
            for i in range(8):
                sv.add_xor_clause([Av(t, i)] + [Rv(i, r) for r in wr], False)
            for j in range(8):
                sv.add_xor_clause([Bv(t, j)] + [Mv(j, m) for m in tm], False)
            for i in range(8):
                for j in range(8):
                    cc = Cv(t, i, j)
                    a, b = Av(t, i), Bv(t, j)
                    sv.add_clause([-cc, a])
                    sv.add_clause([-cc, b])
                    sv.add_clause([cc, -a, -b])
            for k in range(8):
                lhs = [Cv(t, i, j) for i in range(8) for j in range(8) if c[i][j][k]]
                sv.add_xor_clause(lhs, k == 0)
        print(f"  clauses built {time.time()-tb:.1f}s (tmax={tmax})", flush=True)
        t0 = time.time()
        ok = sv.solve()
        dt = time.time() - t0
        if not ok:
            return None, dt
        model = set(sv.get_model())
        R = np.array([[1 if Rv(i, r) in model else 0 for r in range(8)] for i in range(8)], dtype=np.uint8)
        M = np.array([[1 if Mv(j, m) in model else 0 for m in range(8)] for j in range(8)], dtype=np.uint8)
        N = mat_inv_gf2(R)
        if N is None:
            return ("singular", R, M), dt
        return (M, N), dt


if __name__ == "__main__":
    p = int(sys.argv[1], 16) if len(sys.argv) > 1 else 0x1F5
    x0 = int(sys.argv[2]) if len(sys.argv) > 2 else 117
    print(f"p=0x{p:03x} x0={x0}", flush=True)
    res, dt = solve(p, x0)
    print(f"solve time {dt:.1f}s", flush=True)
    if res is None:
        print("UNSAT")
    elif isinstance(res[0], str):
        print("singular R/M (need invertibility constraints)")
    else:
        M, N = res
        good = verify(M, N, p, x0)
        print("verify:", good)
        if good:
            print("M =", M.tolist())
            print("N =", N.tolist())
            print("x0 =", x0, "cA = 0x%02x" % S[x0])
            np.save("/tmp/opencode/sm4_M.npy", M)
            np.save("/tmp/opencode/sm4_N.npy", N)
            import json
            json.dump({"p": p, "x0": x0, "cA": S[x0], "M": M.tolist(), "N": N.tolist()},
                      open("/tmp/opencode/sm4_decomp.json", "w"))
