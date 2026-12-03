//! ops 分发语义测试（M8.1 接线）。
//!
//! 覆盖：软件默认路径锚定（SHA-256 "abc" 官方向量 + GCM 密封性）、
//! 后端安装后公开类型真实分发（可观测的 mock 行为）、二次安装拒绝、
//! 批准模式下安装拒绝。mock 安装是进程级的——本测试二进制**只**含
//! 分发测试，避免污染其他向量测试（它们必须始终运行在软件默认
//! 路径上）。

mod common;

#[cfg(not(feature = "fips"))]
use ferritls_core::ccm::Aes128CcmAny;
use ferritls_core::gcm::Aes128Gcm;
use ferritls_core::ops::{self, AeadCcm, AeadCcmOps, AeadGcm, AeadOps, HashOps};
use ferritls_core::sha2::Sha256;

// —— mock 后端：行为刻意与任何真密码学不同，使分发路径可观测 ——

struct MockAead;

struct MockGcm;

impl AeadGcm for MockGcm {
    fn seal(&self, _nonce: &[u8; 12], _aad: &[u8], buf: &mut [u8]) -> [u8; 16] {
        buf.fill(0xAA);
        [0xBB; 16]
    }

    fn open_compute_tag(&self, _nonce: &[u8; 12], _aad: &[u8], buf: &mut [u8]) -> [u8; 16] {
        buf.fill(0xCC);
        [0xDD; 16]
    }

    fn clone_box(&self) -> Box<dyn AeadGcm> {
        Box::new(MockGcm)
    }
}

impl AeadOps for MockAead {
    fn name(&self) -> &'static str {
        "mock-aead"
    }

    fn aes128_gcm(&self, _key: &[u8; 16]) -> Box<dyn AeadGcm> {
        Box::new(MockGcm)
    }

    fn aes256_gcm(&self, _key: &[u8; 32]) -> Box<dyn AeadGcm> {
        Box::new(MockGcm)
    }
}

struct MockCcm;

impl AeadCcm for MockCcm {
    fn seal(&self, _nonce: &[u8], _aad: &[u8], buf: &mut [u8], tag_out: &mut [u8]) {
        buf.fill(0xAA);
        tag_out.fill(0xBB);
    }

    fn open_compute_tag(&self, _nonce: &[u8], _aad: &[u8], buf: &mut [u8], tag_out: &mut [u8]) {
        buf.fill(0xCC);
        tag_out.fill(0xDD);
    }

    fn clone_box(&self) -> Box<dyn AeadCcm> {
        Box::new(MockCcm)
    }
}

impl AeadCcmOps for MockAead {
    fn name(&self) -> &'static str {
        "mock-aead"
    }

    fn aes128_ccm(&self, _key: &[u8; 16], _tag_len: usize) -> Box<dyn AeadCcm> {
        Box::new(MockCcm)
    }

    fn aes256_ccm(&self, _key: &[u8; 32], _tag_len: usize) -> Box<dyn AeadCcm> {
        Box::new(MockCcm)
    }
}

struct MockHash;

/// 可观测的压缩函数：把工作变量整体写成 0xEE——摘要必为 32 个 0xEE。
fn mock_compress(h: &mut [u32; 8], _block: &[u8; 64]) {
    *h = [0xEEEE_EEEE; 8];
}

impl HashOps for MockHash {
    fn name(&self) -> &'static str {
        "mock-hash"
    }

    fn sha256_compress(&self) -> ferritls_core::ops::Sha256Compress {
        mock_compress
    }
}

static MOCK_AEAD: MockAead = MockAead;
static MOCK_HASH: MockHash = MockHash;

/// 软件默认路径 + 分发生效 + 安装语义（非批准构建）。
///
/// 顺序敏感：mock 安装是进程级且不可撤销，所有软件路径断言必须在
/// 安装之前完成。
#[cfg(not(feature = "fips"))]
#[test]
fn dispatch_and_install_semantics() {
    // 1) 默认软件路径不受接线影响：SHA-256("abc")，FIPS 180-4 官方向量锚
    //    （SHA-2 分发接线推迟到 SHA-NI 阶段，此处仍是纯软件直连）。
    let d = Sha256::one_shot(b"abc");
    common::assert_hex(
        &d,
        "ba7816bf 8f01cfea 414140de 5dae2223 b00361a3 96177a9c b410ff61 f20015ad",
        "sha256(abc)",
    );

    // GCM 软件默认路径：往返 + 密封性 + Clone 一致（完整向量在
    // aes_gcm.rs）。
    let g = Aes128Gcm::new(&[0x07; 16]);
    let sealed = g.seal(&[0x01; 12], b"aad", b"secret");
    assert_eq!(
        g.open(&[0x01; 12], b"aad", &sealed).unwrap(),
        b"secret".to_vec()
    );
    let mut tampered = sealed.clone();
    tampered[0] ^= 1;
    assert_eq!(
        g.open(&[0x01; 12], b"aad", &tampered),
        Err(ferritls_core::Error::VerificationFailed)
    );
    let g2 = g.clone();
    assert_eq!(
        g2.open(&[0x01; 12], b"aad", &sealed).unwrap(),
        b"secret".to_vec()
    );

    // CCM 软件默认路径（安装前构造，供 2c 的保持性断言）。
    let c = Aes128CcmAny::new(&[0x07; 16], 16).unwrap();
    let ccm_sealed = c.seal(&[0x01; 12], b"aad", b"secret").unwrap();
    assert_eq!(
        c.open(&[0x01; 12], b"aad", &ccm_sealed).unwrap(),
        b"secret".to_vec()
    );

    // 2) 安装 mock 后端 → 新实例分发可观测；注册表可观测为已安装。
    ops::install(&MOCK_AEAD).expect("first install succeeds");
    assert!(
        ops::installed_aead().is_some(),
        "installed AEAD backend observable"
    );
    assert_eq!(ops::installed_aead().unwrap().name(), "mock-aead");
    let mock_g = Aes128Gcm::new(&[0x07; 16]);
    let mock_sealed = mock_g.seal(&[0x01; 12], b"aad", b"xy");
    assert_eq!(
        mock_sealed,
        [vec![0xAA, 0xAA], vec![0xBB; 16]].concat(),
        "seal must route through the mock backend"
    );
    // open：mock 计算标签 0xDD.. 与 seal 的 0xBB.. 不匹配 → 统一失败。
    assert_eq!(
        mock_g.open(&[0x01; 12], b"aad", &mock_sealed),
        Err(ferritls_core::Error::VerificationFailed)
    );

    // 2b) 已构造实例保持其构造时的执行核心（ops.rs 文档契约：安装
    //     应在进程初始化阶段完成，安装不得影响既有实例）——安装前
    //     构造的软件实例在安装后仍产出与安装前逐字节一致的软核密文。
    let sealed_again = g.seal(&[0x01; 12], b"aad", b"secret");
    assert_eq!(
        sealed_again, sealed,
        "pre-install instance must keep its software core after install"
    );
    assert_eq!(
        g.open(&[0x01; 12], b"aad", &sealed_again).unwrap(),
        b"secret".to_vec(),
        "pre-install instance still decrypts after install"
    );

    // 2c) CCM 注册表独立于 GCM：install_ccm 后新实例分发可观测。
    ops::install_ccm(&MOCK_AEAD).expect("first ccm install succeeds");
    assert!(
        ops::installed_ccm().is_some(),
        "installed CCM backend observable"
    );
    assert_eq!(ops::installed_ccm().unwrap().name(), "mock-aead");
    let mock_c = Aes128CcmAny::new(&[0x07; 16], 16).unwrap();
    let mut mock_buf = *b"xy";
    let mut mock_tag = [0u8; 16];
    mock_c
        .seal_in_place(&[0x01; 12], b"aad", &mut mock_buf, &mut mock_tag)
        .unwrap();
    assert_eq!(mock_buf, [0xAA, 0xAA], "ccm seal routes through mock");
    assert_eq!(mock_tag, [0xBB; 16]);
    // open：mock 计算标签 0xDD.. 与 seal 的 0xBB.. 不匹配 → 统一失败
    // 且缓冲零化。
    assert_eq!(
        mock_c.open_in_place(&[0x01; 12], b"aad", &mut mock_buf, &mock_tag),
        Err(ferritls_core::Error::VerificationFailed)
    );
    assert!(mock_buf.iter().all(|&b| b == 0), "failed ccm open zeroizes");
    // 安装前构造的 CCM 实例保持软件核心（同 2b 契约）。
    assert_eq!(
        c.seal(&[0x01; 12], b"aad", b"secret").unwrap(),
        ccm_sealed,
        "pre-install ccm instance keeps its software core"
    );
    // CCM 二次安装拒绝。
    assert_eq!(
        ops::install_ccm(&MOCK_AEAD),
        Err(ferritls_core::Error::Unsupported)
    );

    // 3) 二次安装（含同一后端）拒绝。
    assert_eq!(
        ops::install(&MOCK_AEAD),
        Err(ferritls_core::Error::Unsupported)
    );

    // 4) 哈希注册独立于 AEAD：安装后 one_shot 走 mock 压缩函数。
    ops::install_hash(&MOCK_HASH).expect("hash install succeeds");
    assert!(
        ops::installed_hash().is_some(),
        "installed hash backend observable"
    );
    assert_eq!(ops::installed_hash().unwrap().name(), "mock-hash");
    assert_eq!(
        Sha256::one_shot(b"abc"),
        [0xEE; 32],
        "hash dispatch via mock"
    );
    assert_eq!(
        ops::install_hash(&MOCK_HASH),
        Err(ferritls_core::Error::Unsupported)
    );
}

/// 批准模式（`fips` feature 构建）：一切安装被拒绝，软件路径固定。
#[cfg(feature = "fips")]
#[test]
fn fips_refuses_install() {
    assert_eq!(
        ops::install(&MOCK_AEAD),
        Err(ferritls_core::Error::Unsupported)
    );
    assert_eq!(
        ops::install_ccm(&MOCK_AEAD),
        Err(ferritls_core::Error::Unsupported)
    );
    assert_eq!(
        ops::install_hash(&MOCK_HASH),
        Err(ferritls_core::Error::Unsupported)
    );
    // 注册表保持为空（批准模式固定软件路径的观测面）。
    assert!(ops::installed_aead().is_none());
    assert!(ops::installed_ccm().is_none());
    assert!(ops::installed_hash().is_none());
    // 软件路径仍然可用。
    let d = Sha256::one_shot(b"abc");
    common::assert_hex(
        &d,
        "ba7816bf 8f01cfea 414140de 5dae2223 b00361a3 96177a9c b410ff61 f20015ad",
        "sha256(abc) under fips build",
    );
    let g = Aes128Gcm::new(&[0x07; 16]);
    let sealed = g.seal(&[0x01; 12], b"aad", b"secret");
    assert_eq!(
        g.open(&[0x01; 12], b"aad", &sealed).unwrap(),
        b"secret".to_vec()
    );
}
