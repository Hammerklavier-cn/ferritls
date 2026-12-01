#!/usr/bin/env python3
"""SM2 独立参照实现 + M9.3 向量生成（docs/SM.md / docs/ROADMAP.md M9.3）。

用途：为 ferritls-core 的 SM2 曲线/ECDH/签名/密钥装载测试生成派生向量。
链路纪律（AGENTS.md 规则 7，同 gen_sm4_vectors.py 的 AEAD 锚定模式）：

1. 本脚本内的 SM2 是**独立 Python 参照**（通用曲线参数，仿射
   double-and-add），逐条按 GB/T 32918.2-2016 实现；
2. **官方锚**：GB/T 32918.2-2016 附录 A.2 示例 1（示例曲线——
   RFC 8998 §3.2.1 明确允许测试用例使用其他曲线参数集）全部中间值
   （ZA/e/k·G/r/(1+d)⁻¹/s/t/s·G/t·P/和点/R）逐字节复现，与
   gmbz.org.cn 官方 PDF 核对（2026-11-30 下载，URL 见 RFC 8998
   参考文献 [GBT.32918.2-2016]）；
3. **curveSM2 派生向量**（参照锚定后生成）：k·G 锚、ECDH 共享秘密、
   固定 (d,k) 确定性签名（双 ID + 空 ID/长 ID/空消息形态）；
4. **独立交叉**：
   - 点运算/ECDH：第三方 `ecdsa` 库（pip install ecdsa，任意曲线
     支持）逐值核对——OpenSSL 3.5 的 SM2 密钥类型**不支持**普通
     ECDH derive（只实现 GB/T 32918.3 之外的签名/加密，无 exchange
     操作；显式曲线参数编码同样被识别为 SM2），故 ECDH 仲裁走
     ecdsa 库 + 官方锚定参照双链；
   - 签名：自编译 OpenSSL 3.5.5 双向（参照签名 OpenSSL 验、OpenSSL
     签名参照验；`pkeyutl -rawin -digest sm3 -pkeyopt distid:<ID>`，
     docs/SM.md §5.1）；错误 ID 必须验证失败；
   - SM3：复用 gen_sm3_vectors.py 的参照（已全量 OpenSSL 交叉）。
5. 输出确定（固定标量/固定模式字节），落盘
   crates/ferritls-core/tests/vectors/sm/sm2_vectors.json。

用法：
    python3 tools/gen_sm2_vectors.py [--openssl PATH] [--out PATH]

依赖：pip install ecdsa（独立点运算仲裁）；OpenSSL 默认
/usr/local/bin/openssl（自编译构建），经
LD_LIBRARY_PATH=/usr/local/lib:/usr/local/lib64/ 加载自家库。
"""

import argparse
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from datetime import date

# 复用同目录 gen_sm3_vectors.py 的 SM3 参照（M9.1 已全量 OpenSSL 交叉）。
_spec = importlib.util.spec_from_file_location(
    "gen_sm3_vectors",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "gen_sm3_vectors.py"),
)
_sm3mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_sm3mod)
sm3 = _sm3mod.sm3
pattern = _sm3mod.pattern

try:
    from ecdsa.ellipticcurve import CurveFp, Point as EcPoint
except ImportError:
    sys.exit("需要独立点运算仲裁库：pip install ecdsa")


# ---------------------------------------------------------------------------
# 通用曲线算术（独立参照，仿射 double-and-add）
# ---------------------------------------------------------------------------

class Curve:
    def __init__(self, p, a, b, n, gx, gy):
        self.p, self.a, self.b, self.n = p, a, b, n
        self.G = (gx, gy)

    def on_curve(self, P):
        if P is None:
            return True
        x, y = P
        return (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0

    def add(self, P, Q):
        if P is None:
            return Q
        if Q is None:
            return P
        x1, y1 = P
        x2, y2 = Q
        if x1 == x2 and (y1 + y2) % self.p == 0:
            return None
        if P == Q:
            lam = (3 * x1 * x1 + self.a) * pow(2 * y1, -1, self.p) % self.p
        else:
            lam = (y2 - y1) * pow(x2 - x1, -1, self.p) % self.p
        x3 = (lam * lam - x1 - x2) % self.p
        return (x3, (lam * (x1 - x3) - y1) % self.p)

    def mul(self, k, P):
        k %= self.n
        R = None
        while k:
            if k & 1:
                R = self.add(R, P)
            P = self.add(P, P)
            k >>= 1
        return R


def h32(x: int) -> str:
    return f"{x:064x}"


def pt_hex(P) -> dict:
    return {"x": h32(P[0]), "y": h32(P[1])}


# curveSM2（RFC 8998 §3.2.1 与 GB/T 32918.5-2017 双重逐字节核对）。
CURVESM2 = Curve(
    p=0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF,
    a=0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC,
    b=0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93,
    n=0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123,
    gx=0x32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7,
    gy=0xBC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0,
)

# GB/T 32918.2-2016 附录 A.2 示例 1 的示例曲线（官方锚专用）。
EXAMPLE = Curve(
    p=0x8542D69E4C044F18E8B92435BF6FF7DE457283915C45517D722EDB8B08F1DFC3,
    a=0x787968B4FA32C3FD2417842E73BBFEFF2F3C848B6831D7E0EC65228B3937E498,
    b=0x63E4C6D3B23B0C849CF84241484BFE48F61D59A5B16BA06E6E12D1DA27C5249A,
    n=0x8542D69E4C044F18E8B92435BF6FF7DD297720630485628D5AE74EE7C32E79B7,
    gx=0x421DEBD61B62EAB6746434EBC3CC315E32220B3BADD50BDC4C4E6C147FEDD43D,
    gy=0x0680512BCBB42C07D47349D2153B70C4E5D7FDFCBFA36EA1A85841B9E46E09A2,
)

ID_DEFAULT = b"1234567812345678"
ID_TLS13 = b"TLSv1.3+GM+Cipher+Suite"


# ---------------------------------------------------------------------------
# SM2 签名算法（GB/T 32918.2）
# ---------------------------------------------------------------------------

def za(curve: Curve, uid: bytes, P) -> bytes:
    assert len(uid) <= 8191
    entl = (len(uid) * 8).to_bytes(2, "big")
    x, y = P
    material = (
        entl + uid
        + curve.a.to_bytes(32, "big") + curve.b.to_bytes(32, "big")
        + curve.G[0].to_bytes(32, "big") + curve.G[1].to_bytes(32, "big")
        + x.to_bytes(32, "big") + y.to_bytes(32, "big")
    )
    return sm3(material)


def sm2_sign(curve: Curve, d: int, k: int, uid: bytes, msg: bytes) -> dict:
    """返回签名与全部中间值（供官方锚逐字节核对）。"""
    assert 1 <= d <= curve.n - 2
    assert 1 <= k <= curve.n - 1
    P = curve.mul(d, curve.G)
    ZA = za(curve, uid, P)
    e = int.from_bytes(sm3(ZA + msg), "big")
    x1, y1 = curve.mul(k, curve.G)
    r = (e + x1) % curve.n
    assert r != 0 and (r + k) % curve.n != 0, "degenerate k"
    inv = pow(1 + d, -1, curve.n)
    s = inv * (k - r * d) % curve.n
    assert s != 0, "degenerate k"
    return {
        "za": ZA.hex(), "e": h32(e), "e_mod_n": h32(e % curve.n),
        "x1": h32(x1), "y1": h32(y1),
        "r": h32(r), "inv_1_plus_d": h32(inv), "s": h32(s),
        "public": pt_hex(P),
    }


def sm2_verify(curve: Curve, P, uid: bytes, msg: bytes, r: int, s: int) -> dict:
    assert 1 <= r <= curve.n - 1 and 1 <= s <= curve.n - 1
    ZA = za(curve, uid, P)
    e = int.from_bytes(sm3(ZA + msg), "big")
    t = (r + s) % curve.n
    assert t != 0
    SG = curve.mul(s, curve.G)
    TP = curve.mul(t, P)
    x1, y1 = curve.add(SG, TP)
    R = (e + x1) % curve.n
    return {
        "t": h32(t), "sG": pt_hex(SG), "tP": pt_hex(TP),
        "sum": pt_hex((x1, y1)), "R": h32(R), "ok": R == r,
    }


# ---------------------------------------------------------------------------
# 官方锚：GB/T 32918.2-2016 附录 A.2 示例 1（全部中间值逐字节）
# ---------------------------------------------------------------------------

def anchor_official() -> dict:
    uid = b"ALICE123@YAHOO.COM"
    msg = b"message digest"
    d = 0x128B2FA8BD433C6C068C8D803DFF79792A519A55171B1B650C23661D15897263
    k = 0x6CB28D99385C175C94F94E934817663FC176D925DD72B727260DBAAE1FB2F96F
    # 官方 PDF 值（2026-11-30 与 gmbz.org.cn 原文逐字节核对）。
    expect = {
        "za": "f4a38489e32b45b6f876e3ac2168ca392362dc8f23459c1d1146fc3dbfb7bc9a",
        "e": "b524f552cd82b8b028476e005c377fb19a87e6fc682d48bb5d42e3d9b9effe76",
        "x1": "110fcda57615705d5e7b9324ac4b856d23e6d9188b2ae47759514657ce25d112",
        "y1": "1c65d68a4a08601df24b431e0cab4ebe084772b3817e85811a8510b2df7eca1a",
        "r": "40f1ec59f793d9f49e09dcef49130d4194f79fb1eed2caa55bacdb49c4e755d1",
        "inv_1_plus_d": "79bfcf3052c80da7b939e0c6914a18cbb2d96d8555256e83122743a7d4f5f956",
        "s": "6fc6dac32c5d5cf10c77dfb20f7c2eb667a457872fb09ec56327a67ec7deebe7",
        "public": {
            "x": "0ae4c7798aa0f119471bee11825be46202bb79e2a5844495e97c04ff4df2548a",
            "y": "7c0240f88f1cd4e16352a73c17b7f16f07353e53a176d684a9fe0c6bb798e857",
        },
    }
    got = sm2_sign(EXAMPLE, d, k, uid, msg)
    for key, val in expect.items():
        assert got[key] == val, f"official anchor mismatch: {key}"
    r = int(expect["r"], 16)
    s = int(expect["s"], 16)
    P = (int(expect["public"]["x"], 16), int(expect["public"]["y"], 16))
    v = sm2_verify(EXAMPLE, P, uid, msg, r, s)
    assert v["ok"]
    vexpect = {
        "t": "2b75f07ed7ece7ccc1c8986b991f441ad324d6d619fe06dd63ed32e0c997c801",
        "sG": {
            "x": "7deace5fd121bc385a3c6317249f413d28c17291a60dfd83b835a45392d22b0a",
            "y": "2e49d5e5279e5fa91e71fd8f693a64a3c4a9461115a4fc9d79f34edc8bddebd0",
        },
        "tP": {
            "x": "1657fa75bf2adcdc3c1f6cf05ab7b45e04d3acbe8e4085cfa669cb2564f17a9f",
            "y": "19f0115f21e16d2f5c3a485f8575a128bbcddf80296a62f6ac2eb842dd058e50",
        },
        "R": expect["r"],
    }
    for key, val in vexpect.items():
        assert v[key] == val, f"official verify anchor mismatch: {key}"
    assert v["sum"] == {"x": expect["x1"], "y": expect["y1"]}
    return {
        "source": "GB/T 32918.2-2016 Annex A.2 Example 1 (example curve)",
        "curve": {
            "p": h32(EXAMPLE.p), "a": h32(EXAMPLE.a), "b": h32(EXAMPLE.b),
            "n": h32(EXAMPLE.n), "gx": h32(EXAMPLE.G[0]), "gy": h32(EXAMPLE.G[1]),
        },
        "id": uid.hex(), "message": msg.hex(),
        "d": h32(d), "k": h32(k),
        **expect, "verify": vexpect,
    }


# ---------------------------------------------------------------------------
# DER 构造（PKCS#8 / SPKI，供 OpenSSL 交叉与装载测试）
# ---------------------------------------------------------------------------

OID_EC_PUBLIC_KEY = bytes.fromhex("2a8648ce3d0201")
OID_SM2 = bytes.fromhex("2a811ccf5501822d")


def tlv(tag: int, content: bytes) -> bytes:
    if len(content) < 0x80:
        return bytes([tag, len(content)]) + content
    lb = len(content).to_bytes((len(content).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(lb)]) + lb + content


def der_int(x: int) -> bytes:
    b = x.to_bytes(max(1, (x.bit_length() + 7) // 8), "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return tlv(0x02, b)


def encode_sig(r: int, s: int) -> bytes:
    return tlv(0x30, der_int(r) + der_int(s))


def sec1_private(d: int, P) -> bytes:
    point = b"\x04" + P[0].to_bytes(32, "big") + P[1].to_bytes(32, "big")
    body = der_int(1) + tlv(0x04, d.to_bytes(32, "big"))
    body += tlv(0xA1, tlv(0x03, b"\x00" + point))
    return tlv(0x30, body)


def pkcs8_sm2(d: int, P) -> bytes:
    alg = tlv(0x30, tlv(0x06, OID_EC_PUBLIC_KEY) + tlv(0x06, OID_SM2))
    return tlv(0x30, der_int(0) + alg + tlv(0x04, sec1_private(d, P)))


def spki_sm2(P) -> bytes:
    point = b"\x04" + P[0].to_bytes(32, "big") + P[1].to_bytes(32, "big")
    alg = tlv(0x30, tlv(0x06, OID_EC_PUBLIC_KEY) + tlv(0x06, OID_SM2))
    return tlv(0x30, alg + tlv(0x03, b"\x00" + point))


# ---------------------------------------------------------------------------
# OpenSSL 交叉（签名双向；docs/SM.md §5.1）
# ---------------------------------------------------------------------------

class OpenSSL:
    def __init__(self, path: str):
        self.path = path
        self.env = dict(os.environ)
        self.env["LD_LIBRARY_PATH"] = "/usr/local/lib:/usr/local/lib64/"
        ver = self._run(["version"]).stdout.decode().strip()
        if "3.5" not in ver:
            sys.exit(f"unexpected openssl version: {ver}")

    def _run(self, args: list, data: bytes = b"") -> subprocess.CompletedProcess:
        return subprocess.run(
            [self.path] + args, input=data, capture_output=True, env=self.env
        )

    def verify_sig(self, spki_der: bytes, uid: bytes, msg: bytes,
                   sig_der: bytes) -> bool:
        with tempfile.TemporaryDirectory() as td:
            pub = os.path.join(td, "pub.der")
            sig = os.path.join(td, "sig.der")
            open(pub, "wb").write(spki_der)
            open(sig, "wb").write(sig_der)
            r = self._run([
                b"pkeyutl", b"-verify", b"-rawin", b"-digest", b"sm3",
                b"-pkeyopt", b"distid:" + uid,
                b"-inkey", os.fsencode(pub), b"-pubin", b"-keyform", b"DER",
                b"-sigfile", os.fsencode(sig),
            ], msg)
            return r.returncode == 0

    def sign(self, pk8_der: bytes, uid: bytes, msg: bytes) -> bytes:
        with tempfile.TemporaryDirectory() as td:
            key = os.path.join(td, "key.der")
            open(key, "wb").write(pk8_der)
            r = self._run([
                b"pkeyutl", b"-sign", b"-rawin", b"-digest", b"sm3",
                b"-pkeyopt", b"distid:" + uid,
                b"-inkey", os.fsencode(key), b"-keyform", b"DER",
            ], msg)
            assert r.returncode == 0, r.stderr.decode()
            return r.stdout


def ecdsa_oracle_cross(mul_cases: list, ecdh_cases: list) -> None:
    """第三方 ecdsa 库独立核对 curveSM2 点运算与 ECDH。"""
    c = CurveFp(CURVESM2.p, CURVESM2.a, CURVESM2.b)
    G = EcPoint(c, CURVESM2.G[0], CURVESM2.G[1], CURVESM2.n)
    for case in mul_cases:
        k = int(case["k"], 16)
        Q = k * G
        assert h32(Q.x()) == case["x"], f"ecdsa oracle k·G x (k={case['k']})"
        assert h32(Q.y()) == case["y"], f"ecdsa oracle k·G y (k={case['k']})"
    for case in ecdh_cases:
        dA = int(case["dA"], 16)
        dB = int(case["dB"], 16)
        PA = dA * G
        PB = dB * G
        assert h32(PA.x()) == case["PA"]["x"]
        assert h32(PA.y()) == case["PA"]["y"]
        assert h32(PB.x()) == case["PB"]["x"]
        assert h32(PB.y()) == case["PB"]["y"]
        shared = (dA * PB).x()
        assert shared == (dB * PA).x(), "ECDH symmetry"
        assert h32(shared) == case["shared"], "ecdsa oracle ECDH"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--openssl", default=os.environ.get(
        "FERRITLS_SM_OPENSSL", "/usr/local/bin/openssl"))
    ap.add_argument("--out", default=os.path.normpath(os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..",
        "crates/ferritls-core/tests/vectors/sm/sm2_vectors.json")))
    args = ap.parse_args()
    ossl = OpenSSL(args.openssl)

    print("anchoring GB/T 32918.2-2016 Annex A.2 Example 1 ...")
    official = anchor_official()

    n = CURVESM2.n
    # k·G 锚（含边界 k=1/n−1 与大标量）。
    ks = [1, 2, 3, 5, 12345,
          0x1234567890ABCDEFDEADBEEFCAFEBABE,
          0x76543210FEDCBA980123456789ABCDEF,
          n - 1]
    mul_cases = []
    for k in ks:
        x, y = CURVESM2.mul(k, CURVESM2.G)
        mul_cases.append({"k": h32(k), "x": h32(x), "y": h32(y)})

    # ECDH（固定标量对，含 d=1/n−2 边界）。
    ecdh_pairs = [
        (0x3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8,
         0x128B2FA8BD433C6C068C8D803DFF79792A519A55171B1B650C23661D15897263),
        (1, 0x59276E27D506861A16680F3AD9C02DCCEF3CC1FA3CDBE4CE6D54B80DEAC1BC21),
        (n - 2, 0x6CB28D99385C175C94F94E934817663FC176D925DD72B727260DBAAE1FB2F96F),
    ]
    ecdh_cases = []
    for dA, dB in ecdh_pairs:
        PA = CURVESM2.mul(dA, CURVESM2.G)
        PB = CURVESM2.mul(dB, CURVESM2.G)
        shared = CURVESM2.mul(dA, PB)[0]
        assert shared == CURVESM2.mul(dB, PA)[0]
        ecdh_cases.append({
            "dA": h32(dA), "dB": h32(dB),
            "PA": pt_hex(PA), "PB": pt_hex(PB), "shared": h32(shared),
        })

    print("cross-checking point ops / ECDH against ecdsa library ...")
    ecdsa_oracle_cross(mul_cases, ecdh_cases)

    # 确定性签名（固定 d,k；双 ID + 空 ID/长 ID/空消息/长消息形态）。
    d1 = 0x3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8
    d2 = 0x128B2FA8BD433C6C068C8D803DFF79792A519A55171B1B650C23661D15897263
    k1 = 0x59276E27D506861A16680F3AD9C02DCCEF3CC1FA3CDBE4CE6D54B80DEAC1BC21
    k2 = 0x6CB28D99385C175C94F94E934817663FC176D925DD72B727260DBAAE1FB2F96F
    # 长 ID：200 字节非零模式（argv 不得含 NUL；含 ≥0x80 字节，
    # subprocess 以 bytes 参数直传避免 UTF-8 转码）。
    long_id = bytes((13 * i + 7) % 255 + 1 for i in range(200))
    sign_specs = [
        (d1, k1, ID_DEFAULT, b"message digest"),
        (d1, k1, ID_TLS13, b"message digest"),
        (d2, k2, ID_DEFAULT, b""),
        (d2, k2, ID_TLS13, pattern(1000)),
        (d1, k1, b"", b"message digest"),
        (d1, k1, long_id, b"message digest"),
        (n - 2, 1, ID_DEFAULT, b"edge: d=n-2, k=1"),
        (d1, n - 1, ID_TLS13, b"edge: k=n-1"),
    ]
    sign_cases = []
    for d, k, uid, msg in sign_specs:
        got = sm2_sign(CURVESM2, d, k, uid, msg)
        r, s = int(got["r"], 16), int(got["s"], 16)
        P = (int(got["public"]["x"], 16), int(got["public"]["y"], 16))
        v = sm2_verify(CURVESM2, P, uid, msg, r, s)
        assert v["ok"], "reference self-verify"
        sig_der = encode_sig(r, s)
        pk8 = pkcs8_sm2(d, P)
        spki = spki_sm2(P)
        # OpenSSL 双向交叉（空 ID 的 distid: 空值 CLI 不接受——
        # 仅参照链覆盖，记录于 VECTOR-PROVENANCE）。
        openssl_crossed = False
        if uid:
            assert ossl.verify_sig(spki, uid, msg, sig_der), \
                f"OpenSSL must verify reference sig (id={uid[:16]!r})"
            ossl_sig = ossl.sign(pk8, uid, msg)
            # 解析 OpenSSL DER 签名（SEQUENCE{r,s}，最短编码）
            assert ossl_sig[0] == 0x30
            body = ossl_sig[2:2 + ossl_sig[1]]
            assert body[0] == 0x02
            rlen = body[1]
            or_ = int.from_bytes(body[2:2 + rlen], "big")
            rest = body[2 + rlen:]
            assert rest[0] == 0x02
            os_ = int.from_bytes(rest[2:2 + rest[1]], "big")
            ov = sm2_verify(CURVESM2, P, uid, msg, or_, os_)
            assert ov["ok"], "reference must verify OpenSSL sig"
            # 错误 ID 必须失败（双 ID 语义守护）。
            wrong = ID_TLS13 if uid == ID_DEFAULT else ID_DEFAULT
            assert not ossl.verify_sig(spki, wrong, msg, sig_der), \
                "wrong ID must fail"
            openssl_crossed = True
        sign_cases.append({
            "d": h32(d), "k": h32(k), "id": uid.hex(), "message": msg.hex(),
            "za": got["za"], "e": got["e"], "r": got["r"], "s": got["s"],
            "sig_der": sig_der.hex(), "pk8_der": pk8.hex(),
            "spki_der": spki.hex(), "public": got["public"],
            "openssl_crossed": openssl_crossed,
        })
    print(f"OpenSSL sign/verify cross: "
          f"{sum(c['openssl_crossed'] for c in sign_cases)}/{len(sign_cases)} "
          f"(empty-ID case reference-only)")

    doc = {
        "_provenance": (
            "Derived vectors for ferritls M9.3 (docs/VECTOR-PROVENANCE.md). "
            "Generated by tools/gen_sm2_vectors.py: independent Python SM2 "
            "reference anchored byte-exact to GB/T 32918.2-2016 Annex A.2 "
            "Example 1 (official PDF, gmbz.org.cn); curveSM2 point ops/ECDH "
            "cross-checked against the third-party `ecdsa` library; "
            "signatures cross-checked both directions against self-compiled "
            "OpenSSL 3.5.5 (pkeyutl -rawin -digest sm3 -pkeyopt distid). "
            "curveSM2 parameters verified against RFC 8998 §3.2.1 and "
            "GB/T 32918.5-2017. Regenerate: python3 tools/gen_sm2_vectors.py"
        ),
        "_generated": str(date.today()),
        "official_anchor": official,
        "curve": {
            "p": h32(CURVESM2.p), "a": h32(CURVESM2.a), "b": h32(CURVESM2.b),
            "n": h32(CURVESM2.n),
            "gx": h32(CURVESM2.G[0]), "gy": h32(CURVESM2.G[1]),
        },
        "mul_base": mul_cases,
        "ecdh": ecdh_cases,
        "sign": sign_cases,
    }
    out = os.path.normpath(args.out)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w") as f:
        json.dump(doc, f, indent=1)
        f.write("\n")
    print(f"wrote {out}")


if __name__ == "__main__":
    main()