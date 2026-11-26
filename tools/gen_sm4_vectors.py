#!/usr/bin/env python3
"""SM4 独立参照实现 + M9.2 向量生成（docs/GM.md / docs/ROADMAP.md M9.2）。

链路纪律（AGENTS.md 规则 7，同 gen_sm3_vectors.py / ccm.rs M=16 模式）：

1. 本脚本内的 SM4/GCM/CCM 是**独立 Python 参照**，逐条按
   GB/T 32907-2016 / SP 800-38D / RFC 3610 实现；
2. 先对官方锚值自检：GB/T 32907 附录 A.1（单块）/A.2（10⁶ 次迭代）、
   RFC 8998 附录 A.1/A.2（SM4-GCM/SM4-CCM）；
3. SM4-ECB 另经**自编译 OpenSSL 3.5.5** 交叉核对（确定性伪随机块）；
   AEAD 派生向量由已锚定的参照生成（python-cryptography 不支持
   SM4-GCM/CCM，OpenSSL CLI 无 AEAD 入口——同 ccm.rs M=16 链路）；
4. 输出确定，落盘
   crates/ferritls-core/tests/vectors/gm/sm4_vectors.json。

用法：
    python3 tools/gen_sm4_vectors.py [--openssl PATH] [--out PATH]
"""

import argparse
import json
import os
import subprocess
import sys
from datetime import date

M32 = 0xFFFFFFFF

SBOX = bytes.fromhex(
    "d690e9fecce13db716b614c228fb2c05"
    "2b679a762abe04c3aa44132649860699"
    "9c4250f491ef987a33540b43edcfac62"
    "e4b31ca9c908e89580df94fa758f3fa6"
    "4707a7fcf37317ba83593c19e6854fa8"
    "686b81b27164da8bf8eb0f4b70569d35"
    "1e240e5e6358d1a225227c3b01217887"
    "d40046579fd327524c3602e7a0c4c89e"
    "eabf8ad240c738b5a3f7f2cef96115a1"
    "e0ae5da49b341a55ad933230f58cb1e3"
    "1df6e22e8266ca60c02923ab0d534e6f"
    "d5db3745defd8e2f03ff6a726d6c5b51"
    "8d1baf92bbddbc7f11d95c411f105ad8"
    "0ac13188a5cd7bbd2d74d012b8e5b4b0"
    "8969974a0c96777e65b9f109c56ec684"
    "18f07dec3adc4d2079ee5f3ed7cb3948"
)
FK = [0xA3B1BAC6, 0x56AA3350, 0x677D9197, 0xB27022DC]
CK = [
    int.from_bytes(bytes(((4 * i + j) * 7) % 256 for j in range(4)), "big")
    for i in range(32)
]


def rotl(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & M32


def tau(a: int) -> int:
    return int.from_bytes(bytes(SBOX[b] for b in a.to_bytes(4, "big")), "big")


def t(x: int) -> int:
    b = tau(x)
    return b ^ rotl(b, 2) ^ rotl(b, 10) ^ rotl(b, 18) ^ rotl(b, 24)


def t_prime(x: int) -> int:
    b = tau(x)
    return b ^ rotl(b, 13) ^ rotl(b, 23)


def sm4_key_expansion(key: bytes) -> list:
    mk = [int.from_bytes(key[i * 4:i * 4 + 4], "big") for i in range(4)]
    k = [mk[i] ^ FK[i] for i in range(4)]
    rk = []
    for i in range(32):
        k.append(k[i] ^ t_prime(k[i + 1] ^ k[i + 2] ^ k[i + 3] ^ CK[i]))
        rk.append(k[i + 4])
    return rk


def sm4_encrypt_block(rk: list, block: bytes) -> bytes:
    x = [int.from_bytes(block[i * 4:i * 4 + 4], "big") for i in range(4)]
    for i in range(32):
        x.append(x[i] ^ t(x[i + 1] ^ x[i + 2] ^ x[i + 3] ^ rk[i]))
    return b"".join(w.to_bytes(4, "big") for w in x[35:31:-1])


def sm4_decrypt_block(rk: list, block: bytes) -> bytes:
    return sm4_encrypt_block(rk[::-1], block)


# ---- GCM 参照（SP 800-38D；块大端 u128，逐位乘同 Rust gf128_mul）----

R128 = 0xE1 << 120


def gf128_mul(x: int, y: int) -> int:
    z = 0
    v = y
    for i in range(128):
        bit = (x >> (127 - i)) & 1
        z ^= v & (-bit & ((1 << 128) - 1))
        lsb = v & 1
        v >>= 1
        v ^= R128 * lsb
    return z


def ghash(h: int, aad: bytes, ct: bytes) -> int:
    def blocks(data):
        for i in range(0, len(data), 16):
            yield int.from_bytes(data[i:i + 16].ljust(16, b"\x00"), "big")

    y = 0
    for x in list(blocks(aad)) + list(blocks(ct)):
        y = gf128_mul(y ^ x, h)
    lb = ((len(aad) * 8) << 64) | (len(ct) * 8)
    return gf128_mul(y ^ lb, h)


def sm4_gcm_seal(key: bytes, nonce: bytes, aad: bytes, pt: bytes):
    rk = sm4_key_expansion(key)
    h = int.from_bytes(sm4_encrypt_block(rk, b"\x00" * 16), "big")
    j0 = int.from_bytes(nonce + b"\x00\x00\x00\x01", "big")

    def enc_ctr(start, data):
        out = bytearray()
        ctr = start
        for i in range(0, len(data), 16):
            ks = sm4_encrypt_block(rk, ctr.to_bytes(16, "big"))
            chunk = data[i:i + 16]
            out.extend(a ^ b for a, b in zip(chunk, ks))
            ctr = (ctr & ~M32) | ((ctr + 1) & M32)
        return bytes(out)

    ct = enc_ctr((j0 & ~M32) | ((j0 + 1) & M32), pt)
    s = ghash(h, aad, ct)
    tag_base = int.from_bytes(sm4_encrypt_block(rk, j0.to_bytes(16, "big")), "big")
    tag = (tag_base ^ s).to_bytes(16, "big")
    return ct, tag


# ---- CCM 参照（RFC 3610，L=3、M=16，RFC 8998 §3.5.2 参数集）----

def sm4_ccm_seal(key: bytes, nonce: bytes, aad: bytes, pt: bytes):
    rk = sm4_key_expansion(key)
    l, m = 3, 16

    def enc(block):
        return sm4_encrypt_block(rk, block)

    def ctr_block(counter):
        return bytes([l - 1]) + nonce + counter.to_bytes(l, "big")

    # CBC-MAC over B0 || formatted AAD || pt
    flags = (64 if aad else 0) | (((m - 2) // 2) << 3) | (l - 1)
    b0 = bytes([flags]) + nonce + len(pt).to_bytes(l, "big")
    t = bytes(16)
    for blk in [b0]:
        t = enc(bytes(a ^ b for a, b in zip(blk, t)))
    if aad:
        formatted = len(aad).to_bytes(2, "big") + aad
        formatted += b"\x00" * ((-len(formatted)) % 16)
        for i in range(0, len(formatted), 16):
            t = enc(bytes(a ^ b for a, b in zip(formatted[i:i + 16], t)))
    padded = pt + b"\x00" * ((-len(pt)) % 16)
    for i in range(0, len(padded), 16):
        t = enc(bytes(a ^ b for a, b in zip(padded[i:i + 16], t)))
    s0 = enc(ctr_block(0))
    tag = bytes(a ^ b for a, b in zip(t, s0))[:m]
    # CTR from counter 1
    ct = bytearray()
    counter = 1
    for i in range(0, len(pt), 16):
        ks = enc(ctr_block(counter))
        ct.extend(a ^ b for a, b in zip(pt[i:i + 16], ks))
        counter += 1
    return bytes(ct), tag


class OpenSSL:
    def __init__(self, path: str):
        self.path = path
        self.env = dict(os.environ)
        self.env["LD_LIBRARY_PATH"] = "/usr/local/lib:/usr/local/lib64/"

    def sm4_ecb(self, key: bytes, data: bytes) -> bytes:
        r = subprocess.run(
            [self.path, "enc", "-sm4-ecb", "-K", key.hex(), "-nopad"],
            input=data, capture_output=True, env=self.env,
        )
        assert r.returncode == 0, r.stderr.decode()
        return r.stdout


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--openssl", default=os.environ.get(
        "FERRITLS_SM_OPENSSL", "/usr/local/bin/openssl"))
    ap.add_argument("--out", default=os.path.join(
        os.path.dirname(__file__), "..", "crates", "ferritls-core",
        "tests", "vectors", "gm", "sm4_vectors.json"))
    args = ap.parse_args()
    ossl = OpenSSL(args.openssl)

    std_key = bytes.fromhex("0123456789abcdeffedcba9876543210")
    std_pt = std_key

    # ---- 1. GB/T 32907 官方锚值 ----
    rk = sm4_key_expansion(std_key)
    ct1 = sm4_encrypt_block(rk, std_pt)
    assert ct1.hex() == "681edf34d206965e86b3e94f536e4246", ct1.hex()
    assert sm4_decrypt_block(rk, ct1) == std_pt
    print("GB/T 32907 A.1: OK")

    x = std_pt
    for _ in range(1_000_000):
        x = sm4_encrypt_block(rk, x)
    assert x.hex() == "595298c7c6fd271f0402f804c33d3f66", x.hex()
    print("GB/T 32907 A.2 (10^6 iterations): OK")

    # ---- 2. RFC 8998 附录 A 官方 AEAD 锚值 ----
    rfc_nonce = bytes.fromhex("00001234567800000000abcd")
    rfc_pt = bytes.fromhex(
        "AAAAAAAAAAAAAAAA" "BBBBBBBBBBBBBBBB" "CCCCCCCCCCCCCCCC"
        "DDDDDDDDDDDDDDDD" "EEEEEEEEEEEEEEEE" "FFFFFFFFFFFFFFFF"
        "EEEEEEEEEEEEEEEE" "AAAAAAAAAAAAAAAA")
    rfc_aad = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
    gcm_ct, gcm_tag = sm4_gcm_seal(std_key, rfc_nonce, rfc_aad, rfc_pt)
    assert gcm_ct.hex() == (
        "17f399f08c67d5ee19d0dc9969c4bb7d" "5fd46fd3756489069157b282bb200735"
        "d82710ca5c22f0ccfa7cbf93d496ac15" "a56834cbcf98c397b4024a2691233b8d"), gcm_ct.hex()
    assert gcm_tag.hex() == "83de3541e4c2b58177e065a9bf7b62ec", gcm_tag.hex()
    ccm_ct, ccm_tag = sm4_ccm_seal(std_key, rfc_nonce, rfc_aad, rfc_pt)
    assert ccm_ct.hex() == (
        "48af93501fa62adbcd414cce6034d895" "dda1bf8f132f042098661572e7483094"
        "fd12e518ce062c98acee28d95df4416b" "ed31a2f04476c18bb40c84a74b97dc5b"), ccm_ct.hex()
    assert ccm_tag.hex() == "16842d4fa186f56ab33256971fa110f4", ccm_tag.hex()
    print("RFC 8998 A.1/A.2 (SM4-GCM/CCM): OK")

    # ---- 3. SM4-ECB 与 OpenSSL 交叉（确定性伪随机块）----
    seed = 0x9E3779B9
    blocks = bytearray()
    for _ in range(64 * 16):
        seed ^= (seed << 13) & M32
        seed ^= seed >> 17
        seed ^= (seed << 5) & M32
        blocks.append(seed & 0xFF)
    blocks = bytes(blocks)
    key2 = bytes((i * 37 + 11) % 256 for i in range(16))
    rk2 = sm4_key_expansion(key2)
    ref = b"".join(sm4_encrypt_block(rk2, blocks[i:i + 16])
                   for i in range(0, len(blocks), 16))
    assert ossl.sm4_ecb(key2, blocks) == ref, "SM4-ECB OpenSSL cross-check"
    ecb_cases = [{"key": key2.hex(), "pt": blocks[i:i + 16].hex(),
                  "ct": ref[i:i + 16].hex()}
                 for i in range(0, 64 * 16, 16)]
    print(f"SM4-ECB OpenSSL cross-check: {len(ecb_cases)} blocks OK")

    # ---- 4. 派生 AEAD 向量（已锚定参照生成）----
    key3 = bytes((i * 53 + 7) % 256 for i in range(16))
    nonce3 = bytes((i * 29 + 3) % 256 for i in range(12))
    aead_cases = []
    for pt_len in [0, 1, 15, 16, 17, 31, 32, 33, 256, 1024]:
        for aad_len in [0, 1, 20, 31]:
            pt = bytes((i * 13 + 7) % 256 for i in range(pt_len))
            aad = bytes((i * 11 + 5) % 256 for i in range(aad_len))
            gct, gtag = sm4_gcm_seal(key3, nonce3, aad, pt)
            cct, ctag = sm4_ccm_seal(key3, nonce3, aad, pt)
            aead_cases.append({
                "key": key3.hex(), "nonce": nonce3.hex(),
                "pt": pt.hex(), "aad": aad.hex(),
                "gcm_ct": gct.hex(), "gcm_tag": gtag.hex(),
                "ccm_ct": cct.hex(), "ccm_tag": ctag.hex(),
            })
    print(f"derived AEAD cases: {len(aead_cases)} OK")

    doc = {
        "_provenance": {
            "generator": "tools/gen_sm4_vectors.py",
            "date": date.today().isoformat(),
            "reference": "independent Python SM4/GCM/CCM per GB/T 32907-2016 / SP 800-38D / RFC 3610",
            "official_anchors": "GB/T 32907 A.1/A.2 (gmbz.org.cn PDF) + RFC 8998 A.1/A.2",
            "cross_check": "SM4-ECB vs self-compiled OpenSSL 3.5.5 (64 blocks); AEAD reference anchored to RFC 8998 official vectors (python-cryptography lacks SM4-GCM/CCM, OpenSSL CLI lacks AEAD entry — same chain as ccm.rs M=16)",
            "note": "regenerate: python3 tools/gen_sm4_vectors.py (10^6-iteration anchor takes ~2 min)",
        },
        "official": {
            "key": std_key.hex(),
            "pt": std_pt.hex(),
            "ct": ct1.hex(),
            "million_iter_ct": x.hex(),
            "rfc8998": {
                "nonce": rfc_nonce.hex(), "pt": rfc_pt.hex(), "aad": rfc_aad.hex(),
                "gcm_ct": gcm_ct.hex(), "gcm_tag": gcm_tag.hex(),
                "ccm_ct": ccm_ct.hex(), "ccm_tag": ccm_tag.hex(),
            },
        },
        "ecb": ecb_cases,
        "aead": aead_cases,
    }
    out = os.path.normpath(args.out)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w") as f:
        json.dump(doc, f, indent=1)
        f.write("\n")
    print(f"wrote {out}")


if __name__ == "__main__":
    main()