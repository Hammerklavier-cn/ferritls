//! AES-NI 后端安装后的三方互操作矩阵（M8.1）。
//!
//! **独立测试二进制**：`install()` 是进程级且不可撤销的——本文件与
//! `interop.rs` 分离，保证后者的矩阵始终运行在软件默认路径上。安装后
//! ferritls 侧的 AES-GCM 执行核心为 AES-NI/CLMUL，交叉对象不变：
//!
//! 1. ferritls(Ni) ↔ ferritls(Ni)：批准套件 × X25519/P-256；
//! 2. ring ↔ ferritls(Ni) 与 ferritls(Ni) ↔ ring：打破自握手盲区的
//!    交叉矩阵在硬件路径上重复（记录层密文由 Ni 产出、ring 验证，
//!    反之亦然——等价于对 Ni 密码学正确性的独立实现裁决）。
//!
//! CPU 不支持时 `install()` 失败，测试打印后跳过；CCM/ChaCha 不经
//! AES 路径，不在本矩阵重复（软件路径已由 interop.rs 覆盖）。
//!
//! 全量 Ni 覆盖由 `FERRITLS_TEST_NI=1` 腿承担（两 crate 的 tests/common
//! 经 ctor 预 main 完成 AES-NI + SHA-NI 双安装，全部既有测试原样重跑）；
//! 本文件保留显式 A/B 职责：Ni 安装后的握手矩阵与 ring 交叉裁决。

#![cfg(target_arch = "x86_64")]

mod common;

use common::{assert_handshake, cross_handshake, ferritls_pinned, ring_pinned};
use rustls::crypto::CryptoProvider;
use std::sync::OnceLock;

/// 安装结果进程级缓存：首个测试执行 `install()`，后续测试复用其结果。
/// core 对重复安装返回 `Err(Unsupported)`，不能与"CPU 不支持"混同
/// （否则每个二进制只有单个测试真正走 Ni 路径）。
static NI_INSTALLED: OnceLock<bool> = OnceLock::new();

fn setup() -> bool {
    // FERRITLS_TEST_NI 腿下 ctor 钩子已预 main 完成双安装：core 拒绝重复
    // 安装，先查注册表，已装直接复用（钩子侧安装失败是硬失败，此处只处理
    // 默认腿的"CPU 不支持"软跳过）。
    if ferritls_core::ops::installed_aead().is_some() {
        return true;
    }
    *NI_INSTALLED.get_or_init(|| match ferritls_backend_x86_64::install() {
        Ok(()) => {
            assert!(
                ferritls_core::ops::installed_aead().is_some(),
                "installed AES backend must be observable via the core ops registry"
            );
            // SHA-NI 与 AES 安装相互独立：缺 SHA 扩展时告警继续（AES 矩阵
            // 仍有效），KAT 失败则 panic。
            match ferritls_backend_x86_64::install_hash() {
                Ok(()) => {}
                Err(ferritls_core::Error::Unsupported) => {
                    eprintln!("sha-ni backend unavailable; AES-NI matrix still runs");
                }
                Err(e) => panic!("sha-ni power-up self-test failed: {e:?}"),
            }
            true
        }
        Err(e) => {
            eprintln!("aesni backend unavailable ({e:?}); skipping Ni interop matrix");
            false
        }
    })
}

/// TLS 1.2 版本：套件是 `Tls12CipherSuite`，provider 清空 TLS 1.3 列表。
#[cfg(feature = "tls12")]
fn assert_handshake_tls12(
    suite: &'static rustls::Tls12CipherSuite,
    group: &'static dyn rustls::crypto::kx::SupportedKxGroup,
) {
    let mk = || common::ferritls_pinned_tls12(suite, group);
    common::handshake_ping_pong(
        common::server_config(mk()).expect("server config"),
        common::client_config(mk()),
        suite.common.suite,
    )
    .expect("handshake");
}

// ---------- ferritls(Ni) ↔ ferritls(Ni) ----------

#[test]
fn ni_ping_pong_aes128gcm_x25519() {
    if !setup() {
        return;
    }
    assert_handshake(
        ferritls_rustls::cipher::tls13_aes_128_gcm_sha256(),
        ferritls_rustls::kx::X25519_GROUP,
    );
}

#[test]
fn ni_ping_pong_aes128gcm_p256() {
    if !setup() {
        return;
    }
    assert_handshake(
        ferritls_rustls::cipher::tls13_aes_128_gcm_sha256(),
        ferritls_rustls::kx::SECP256R1_GROUP,
    );
}

#[test]
fn ni_ping_pong_aes256gcm_x25519() {
    if !setup() {
        return;
    }
    assert_handshake(
        ferritls_rustls::cipher::tls13_aes_256_gcm_sha384(),
        ferritls_rustls::kx::X25519_GROUP,
    );
}

/// TLS 1.2 GCM 也走 Ni 的 AES-GCM 执行核心；CCM/ChaCha 不经该路径，
/// 仍由软件矩阵与 OpenSSL 仲裁覆盖。
#[cfg(feature = "tls12")]
#[test]
fn ni_ping_pong_tls12_aes128gcm_x25519() {
    if !setup() {
        return;
    }
    assert_handshake_tls12(
        ferritls_rustls::tls12::tls12_ecdhe_ecdsa_with_aes_128_gcm_sha256(),
        ferritls_rustls::kx::X25519_GROUP,
    );
}

#[cfg(feature = "tls12")]
#[test]
fn ni_ping_pong_tls12_aes256gcm_x25519() {
    if !setup() {
        return;
    }
    assert_handshake_tls12(
        ferritls_rustls::tls12::tls12_ecdhe_ecdsa_with_aes_256_gcm_sha384(),
        ferritls_rustls::kx::X25519_GROUP,
    );
}

#[test]
fn ni_fips_mode_matrix() {
    if !setup() {
        return;
    }
    for suite in ferritls_rustls::cipher::fips_tls13_suites() {
        for group in ferritls_rustls::kx::FIPS_KX_GROUPS {
            assert_handshake(suite, *group);
        }
    }
}

// ---------- ring ↔ ferritls(Ni) 双向交叉 ----------

fn ferritls_ni_pinned(
    suite: &'static rustls::Tls13CipherSuite,
    group: &'static dyn rustls::crypto::kx::SupportedKxGroup,
) -> CryptoProvider {
    // install 已由 setup() 完成；此处 provider 构造经 core 公开 API
    // 取到 Ni 执行核心。
    ferritls_pinned(suite, group)
}

#[test]
fn ni_ring_client_ferritls_server_aes128gcm() {
    if !setup() {
        return;
    }
    let s = ferritls_rustls::cipher::tls13_aes_128_gcm_sha256();
    cross_handshake(
        ring_pinned(s),
        ferritls_ni_pinned(s, ferritls_rustls::kx::X25519_GROUP),
        s.common.suite,
    );
}

#[test]
fn ni_ring_client_ferritls_server_aes256gcm() {
    if !setup() {
        return;
    }
    let s = ferritls_rustls::cipher::tls13_aes_256_gcm_sha384();
    cross_handshake(
        ring_pinned(s),
        ferritls_ni_pinned(s, ferritls_rustls::kx::X25519_GROUP),
        s.common.suite,
    );
}

#[test]
fn ni_ferritls_client_ring_server_aes128gcm() {
    if !setup() {
        return;
    }
    let s = ferritls_rustls::cipher::tls13_aes_128_gcm_sha256();
    cross_handshake(
        ferritls_ni_pinned(s, ferritls_rustls::kx::X25519_GROUP),
        ring_pinned(s),
        s.common.suite,
    );
}

#[test]
fn ni_ferritls_client_ring_server_aes256gcm() {
    if !setup() {
        return;
    }
    let s = ferritls_rustls::cipher::tls13_aes_256_gcm_sha384();
    cross_handshake(
        ferritls_ni_pinned(s, ferritls_rustls::kx::X25519_GROUP),
        ring_pinned(s),
        s.common.suite,
    );
}
