//! 最小 DER 解析：PKCS#8 / SEC1 / PKCS#1 私钥与 SPKI 公钥的拆包。
//!
//! 只为 [`crate::sign`] 的密钥加载与 rustls `KeyProvider` 服务，
//! **不是**通用 ASN.1 库。X.509 证书解析由 rustls-webpki 负责，在边界外。
//!
//! 安全：解析对象为攻击者可控输入——任何畸形输入返回
//! [`Error::InvalidInput`](crate::Error)，绝不 panic、绝不越界。

use crate::Error;

/// 算法 OID（DER 编码的 AlgorithmIdentifier 内容里常用值）。
pub mod oid {
    /// id-ecPublicKey（1.2.840.10045.2.1）
    pub const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    /// prime256v1（1.2.840.10045.3.1.7）
    pub const PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    /// secp384r1（1.3.132.0.34）
    pub const SECP384R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
    /// rsaEncryption（1.2.840.113549.1.1.1）
    pub const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
    /// Ed25519（1.3.101.112）
    pub const ED25519: &[u8] = &[0x2b, 0x65, 0x70];
    /// SM2 曲线（curveSM2，1.2.156.10197.1.301；GB/T 32918.5，
    /// RFC 8998 §3.2.1）。M9.3：PKCS#8 与 P-256 同构（id-ecPublicKey
    /// + 本曲线 OID 参数，内层 RFC 5915 ECPrivateKey）。
    pub const SM2: &[u8] = &[0x2a, 0x81, 0x1c, 0xcf, 0x55, 0x01, 0x82, 0x2d];
    /// SM2-with-SM3 签名算法（1.2.156.10197.1.501；参数 absent，
    /// docs/GM.md §4 实测 DER）。M9.4 适配层验证算法用。
    pub const SM2_WITH_SM3: &[u8] = &[0x2a, 0x81, 0x1c, 0xcf, 0x55, 0x01, 0x83, 0x75];
}

/// 读取一个 TLV 元素：返回 (tag, 内容切片, 剩余字节)。
pub fn read_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), Error> {
    if input.len() < 2 {
        return Err(Error::InvalidInput);
    }
    let tag = input[0];
    // 长度首字节
    let first = input[1] as usize;
    let (len, rest_off) = if first < 0x80 {
        (first, 2)
    } else {
        let n = first & 0x7f;
        // 长度过长（>4 字节）或非最短编码一律拒绝
        if n == 0 || n > 4 || n + 2 > input.len() {
            return Err(Error::InvalidInput);
        }
        let mut len = 0usize;
        for k in 0..n {
            len = (len << 8) | input[2 + k] as usize;
        }
        // 非最短编码拒绝（首字节为 0；或长度 < 0x80 却用了长形式）
        if input[2] == 0 || len < 0x80 {
            return Err(Error::InvalidInput);
        }
        (len, 2 + n)
    };
    // 长度比较不得先加后比：4 字节长形式在 32 位 usize 目标上
    // `rest_off + len` 会回绕（近 u32::MAX 的 0x84 长度），debug 断言
    // 与溢出切片皆 panic——改为减法方向比较（2026-11 修复；64 位上
    // 行为不变，`30 84 ff ff ff ff` 仍为 Err）。
    if len > input.len() - rest_off {
        return Err(Error::InvalidInput);
    }
    Ok((
        tag,
        &input[rest_off..rest_off + len],
        &input[rest_off + len..],
    ))
}

/// 期望指定 tag 的 TLV。
pub fn expect(tag: u8, input: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    let (t, content, rest) = read_tlv(input)?;
    if t != tag {
        return Err(Error::InvalidInput);
    }
    Ok((content, rest))
}

/// SEQUENCE 内容。
pub fn sequence(input: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    expect(0x30, input)
}

/// OCTET STRING 内容。
pub fn octet_string(input: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    expect(0x04, input)
}

/// BIT STRING：去掉首个未使用位数 octet（必须为 0）。
pub fn bit_string(input: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    let (content, rest) = expect(0x03, input)?;
    if content.is_empty() || content[0] != 0 {
        return Err(Error::InvalidInput);
    }
    Ok((&content[1..], rest))
}

/// OBJECT IDENTIFIER（返回原始内容字节）。
pub fn object_identifier(input: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    expect(0x06, input)
}

/// INTEGER：去除符号前导零后的绝对值字节（正数）。
/// 解析 INTEGER 内容（DER 最短编码）。
pub fn integer(input: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    let (content, rest) = expect(0x02, input)?;
    if content.is_empty() {
        return Err(Error::InvalidInput);
    }
    // 正整数：首字节高位为 0，或长度 1
    if content[0] & 0x80 != 0 {
        return Err(Error::InvalidInput);
    }
    // DER 最短编码：前导 0x00 只允许出现一次且仅在次字节高位为 1 时
    // （"prepending 0's" 类攻击即利用宽容解析器）
    if content.len() >= 2 && content[0] == 0 && content[1] & 0x80 == 0 {
        return Err(Error::InvalidInput);
    }
    // 去除唯一合法的前导零
    let mut s = 0;
    while s + 1 < content.len() && content[s] == 0 {
        s += 1;
    }
    Ok((&content[s..], rest))
}

/// 解析后的私钥内容（按算法分派给 [`crate::sign`] 各类型）。
#[derive(Debug)]
pub enum ParsedPrivateKey {
    /// P-256：32 字节标量与（可选携带的）未压缩 SEC1 公钥点。
    P256 {
        /// SEC1 privateKey OCTET STRING 内的标量。
        scalar: [u8; 32],
        /// 未压缩 SEC1 公钥点（0x04||X||Y），SEC1 结构中可选携带。
        public_sec1: Option<Vec<u8>>,
    },
    /// P-384：48 字节标量与（可选携带的）未压缩 SEC1 公钥点。
    P384 {
        /// SEC1 privateKey OCTET STRING 内的标量。
        scalar: [u8; 48],
        /// 未压缩 SEC1 公钥点。
        public_sec1: Option<Vec<u8>>,
    },
    /// RSA PKCS#1 私钥（DER 内容，供 sign::rsa 二次解析）。
    RsaPkcs1(Vec<u8>),
    /// Ed25519：32 字节种子。
    Ed25519(Vec<u8>),
    /// SM2（curveSM2，M9.3）：32 字节标量与（可选携带的）未压缩
    /// SEC1 公钥点。装载范围校验（d ∈ [1, n−2]）在
    /// `sign::sm2::SigningKey::from_scalar`（gm feature）。
    ///
    /// 门控例外（docs/ROADMAP.md M9.3）：本变体与 SM2 OID 解析分派
    /// **不**随 gm 门控——纯 DER 分派无密码学，保证适配层穷举 match
    /// 在任意 feature 组合下编译；SM2 密码学实现全部 gm 门控。
    Sm2 {
        /// SEC1 privateKey OCTET STRING 内的标量。
        scalar: [u8; 32],
        /// 未压缩 SEC1 公钥点。
        public_sec1: Option<Vec<u8>>,
    },
}

/// 解析 PKCS#8 PrivateKeyInfo（RFC 5958/5208）。
///
/// PrivateKeyInfo ::= SEQUENCE {
///   version INTEGER (0),
///   privateKeyAlgorithm AlgorithmIdentifier,
///   privateKey OCTET STRING,
///   `attributes [0] IMPLICIT OPTIONAL` }
///
/// AlgorithmIdentifier 的 parameters 按算法强制（各自 RFC 的 MUST）：
///
/// - **Ed25519：必须省略**（RFC 8410 §7）——openssl
///   `genpkey -algorithm ed25519` 产物即无参数形态；
/// - **id-ecPublicKey：必须为 namedCurve OID**（RFC 5480 §2.1）——
///   支持 prime256v1 / secp384r1 / curveSM2（SM2 与 P-256 同构，
///   M9.3）；
/// - **rsaEncryption：必须为 NULL**（RFC 8017 §A.1）。
pub fn parse_pkcs8_private_key(der: &[u8]) -> Result<ParsedPrivateKey, Error> {
    let (seq, rest) = sequence(der)?;
    // PKCS#8 后不得有剩余字节
    if !rest.is_empty() {
        return Err(Error::InvalidInput);
    }
    let (version, rest) = integer(seq)?;
    if version.len() != 1 || version[0] != 0 {
        return Err(Error::InvalidInput);
    }
    // AlgorithmIdentifier ::= SEQUENCE { algorithm OID, parameters ANY }
    // parameters 的缺席/形态由各算法分支校验（Ed25519 要求缺席），
    // 不在此处统一要求 TLV 存在。
    let (alg_seq, rest) = sequence(rest)?;
    let (oid, alg_rest) = object_identifier(alg_seq)?;
    let (key_bytes, rest) = octet_string(rest)?;
    // [0] attributes 可选——存在则必须恰为一个 [0] 元素（内容忽略）
    if !rest.is_empty() {
        if rest[0] != 0xa0 {
            return Err(Error::InvalidInput);
        }
        let (_ptag, _content, tail) = read_tlv(rest)?;
        if !tail.is_empty() {
            return Err(Error::InvalidInput);
        }
    }

    if oid == oid::ED25519 {
        // RFC 8410 §7：parameters 必须省略
        if !alg_rest.is_empty() {
            return Err(Error::InvalidInput);
        }
        // Ed25519 私钥 = OCTET STRING(32)
        let (seed, inner_rest) = octet_string(key_bytes)?;
        if !inner_rest.is_empty() || seed.len() != 32 {
            return Err(Error::InvalidInput);
        }
        return Ok(ParsedPrivateKey::Ed25519(seed.to_vec()));
    }
    if oid == oid::RSA_ENCRYPTION {
        // RFC 8017 §A.1：parameters 必须为 NULL（05 00）
        match read_tlv(alg_rest) {
            Ok((0x05, params, tail)) if params.is_empty() && tail.is_empty() => {}
            _ => return Err(Error::InvalidInput),
        }
        // privateKey OCTET STRING 的内容即 PKCS#1 RSAPrivateKey DER
        //（RSA 不再包一层 OCTET STRING；Ed25519 才是双层包裹）
        return Ok(ParsedPrivateKey::RsaPkcs1(key_bytes.to_vec()));
    }
    if oid == oid::EC_PUBLIC_KEY {
        // RFC 5480：parameters 必须为 namedCurve OID（TLV：tag 0x06 +
        // 长度 + OID 内容），缺席即拒绝
        let (ptag, params, tail) = read_tlv(alg_rest)?;
        if ptag != 0x06 || !tail.is_empty() {
            return Err(Error::InvalidInput);
        }
        let curve_oid = params;
        let is_sm2 = curve_oid == oid::SM2;
        let curve = if curve_oid == oid::PRIME256V1 || is_sm2 {
            32usize
        } else if curve_oid == oid::SECP384R1 {
            48usize
        } else {
            return Err(Error::InvalidInput);
        };
        // SEC1 ECPrivateKey ::= SEQUENCE { version INTEGER(1), privateKey OCTET STRING,
        //   publicKey [1] BIT STRING OPTIONAL }
        let (sec1, sec1_rest) = sequence(key_bytes)?;
        if !sec1_rest.is_empty() {
            return Err(Error::InvalidInput);
        }
        let (sec_ver, sec1_rest) = integer(sec1)?;
        if sec_ver.len() != 1 || sec_ver[0] != 1 {
            return Err(Error::InvalidInput);
        }
        let (priv_key, sec1_rest) = octet_string(sec1_rest)?;
        if priv_key.len() != curve || !sec1_rest.is_empty() && sec1_rest[0] != 0xa1 {
            return Err(Error::InvalidInput);
        }
        // 可选公钥 [1]：两种现实编码都要接受——
        //  - [1] EXPLICIT：内容 = 内层 BIT STRING TLV（openssl 产物）；
        //  - [1] IMPLICIT：内容 = 未使用位数（0x00）+ 未压缩 SEC1 点。
        let mut public_sec1 = None;
        if !sec1_rest.is_empty() {
            let (ptag, content, pub_rest) = read_tlv(sec1_rest)?;
            if ptag != 0xa1 || !pub_rest.is_empty() || content.is_empty() {
                return Err(Error::InvalidInput);
            }
            let point: &[u8] = if content[0] == 0x03 {
                let (itag, bits, rest2) = read_tlv(content)?;
                if itag != 0x03 || !rest2.is_empty() || bits.is_empty() || bits[0] != 0 {
                    return Err(Error::InvalidInput);
                }
                &bits[1..]
            } else if content[0] == 0x00 {
                &content[1..]
            } else {
                return Err(Error::InvalidInput);
            };
            if point.len() != 1 + 2 * curve || point[0] != 0x04 {
                return Err(Error::InvalidInput);
            }
            public_sec1 = Some(point.to_vec());
        }
        let mut scalar = [0u8; 48];
        scalar[..curve].copy_from_slice(priv_key);
        return if curve == 32 {
            let mut s256 = [0u8; 32];
            s256.copy_from_slice(&scalar[..32]);
            if is_sm2 {
                Ok(ParsedPrivateKey::Sm2 {
                    scalar: s256,
                    public_sec1,
                })
            } else {
                Ok(ParsedPrivateKey::P256 {
                    scalar: s256,
                    public_sec1,
                })
            }
        } else {
            Ok(ParsedPrivateKey::P384 {
                scalar,
                public_sec1,
            })
        };
    }
    Err(Error::InvalidInput)
}
