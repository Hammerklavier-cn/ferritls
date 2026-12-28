# ferritls

[English](README.md) | [简体中文](README.zh.md)

ferritls 是纯 Rust 的 [rustls](https://github.com/rustls/rustls)
`CryptoProvider`：密码学核心无 C、无汇编、无 `unsafe`，按 FIPS 140-3
模块边界组织。构建不需要 C 工具链（区别于 `aws-lc-rs`），接替已停更的
`rustls-rustcrypto`。

## 亮点

- **TLS 1.3**：AES-128/256-GCM、AES-128-CCM（含 CCM_8）、
  ChaCha20-Poly1305
- **TLS 1.2**（默认 `tls12` feature）：ECDHE AEAD 套件——
  AES-128/256-GCM、ChaCha20-Poly1305、AES-128/256-CCM（含 CCM_8）
- **密钥交换**：X25519、P-256/384、ML-KEM-512/768/1024（FIPS 203）
  与 X25519MLKEM768 混合
- **证书签名**：ECDSA P-256/384、RSA-PSS / PKCS#1 v1.5、Ed25519
- **QUIC** 包保护（RFC 9001，GCM 与 ChaCha 套件）
- **批准模式**（`fips` feature）：仅 NIST 批准算法、SP 800-90A
  CTR-DRBG、上电自检
- **国密**（`sm` feature，默认关闭）：RFC 8998 TLS 1.3 套件
  `TLS_SM4_GCM_SM3` / `TLS_SM4_CCM_SM3`（curveSM2 + sm2sig_sm3）——
  见 [docs/SM.md](docs/SM.md)
- 可选 **x86_64 硬件后端**（AES-NI / SHA-NI）：
  [`ferritls-backend-x86_64`](https://crates.io/crates/ferritls-backend-x86_64)，
  独立 crate、运行时注册，FIPS 边界外
- 测试面：NIST/RFC/CAVP 官方向量、Wycheproof 2300+ 用例、rustls-ring
  交叉互操作、持续 fuzz

## 用法

```toml
[dependencies]
ferritls-rustls = "0.10"
```

```rust
// 进程内一次，在构建任何 TLS 配置之前：
ferritls_rustls::default_provider().install_default()?;

// 此后 rustls 默认使用 ferritls：
let config = rustls::ClientConfig::builder()
    .with_root_certificates(roots)
    .with_no_client_auth();
```

不想碰进程全局状态时，显式传入 provider：

```rust
use std::sync::Arc;

let provider = Arc::new(ferritls_rustls::default_provider());
let config = rustls::ClientConfig::builder_with_provider(provider)
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
```

服务端配置、批准模式、QUIC、reqwest 集成见
**[API 文档](https://docs.rs/ferritls-rustls)**。`sm` 开启时
`default_provider()` 是混合栈；严格仅国密配置用 `sm_provider()`
（[docs/SM.md](docs/SM.md)）。

### 硬件后端（x86_64，可选）

```toml
[dependencies]
ferritls-backend-x86_64 = "0.10"
```

```rust
// 进程内一次，在构造任何密钥对象之前（仅 x86_64 有内容；
// 其他目标上本 crate 为空，此块可直接裁掉）：
#[cfg(target_arch = "x86_64")]
ferritls_backend_x86_64::install()?;
```

探测/KAT 失败语义、`fips` 构建拒绝、性能数字见
[`ferritls-backend-x86_64` README](crates/ferritls-backend-x86_64/README.md)。

## 构建要求

默认 feature `simd` 使用标准库 `core::simd`（portable_simd），在
**stable 工具链**上需要 `RUSTC_BOOTSTRAP=1`（本仓库的
`.cargo/config.toml` 已提供；nightly 无需设置，portable_simd 稳定后
此要求自动移除）。退出方式：关闭默认 feature，标量路径始终保留：

```toml
ferritls-core = { version = "0.10", default-features = false }
```

`tls12` 是独立的默认 feature，关闭默认 feature 会同时关闭两者；
若要在标量路径保留 TLS 1.2：

```toml
ferritls-rustls = { version = "0.10", default-features = false, features = ["tls12"] }
```

## 测试

```bash
cargo test --workspace                              # 全量（--all-features 加跑 ring 交叉互操作）
cargo test -p ferritls-core --no-default-features   # 标量回退路径
cargo test -p ferritls-core --features fips         # 批准模式门控
cargo test -p ferritls-core --features sm           # 国密原语
```

完整矩阵——TLS 1.2 各腿、AES-NI/SHA-NI 后端重跑
（`FERRITLS_TEST_NI=1`）、clippy——见 [AGENTS.md](AGENTS.md) §6.3。

## 基准测试

```bash
cargo bench -p ferritls-core                         # 原语（aead/hash/ecdh/sign/drbg/kem）
cargo bench -p ferritls-interop --bench handshake    # TLS 1.3 全握手 vs rustls-ring
cargo bench -p ferritls-backend-x86_64               # 软/Ni 逐记录对照（x86_64）
```

`python3 tools/bench_matrix.py` 对照标量、simd、simd+硬件三种配置与
OpenSSL 的差距，输出 Markdown 报告（`--quick` 为冒烟档）。方法论、
回归基线与平台说明见 [docs/BENCHMARKS.md](docs/BENCHMARKS.md)。

## FIPS 140-3 状态

ferritls 按 FIPS 140-3 密码模块边界组织（边界 = `ferritls-core`
crate），**尚未通过 CMVP 认证**：一切 `fips()` 钩子返回 `false`，
`fips` feature 表示“按批准模式运行”而非认证声明。批准模式的 TLS 1.2
套件面为 GCM×4 + CCM M=16×2（ChaCha20-Poly1305 与 CCM_8 仅默认模式）。
路线见 [docs/FIPS.md](docs/FIPS.md)。

## 许可

Apache-2.0 OR MIT（[LICENSE-APACHE](LICENSE-APACHE)、
[LICENSE-MIT](LICENSE-MIT)）。贡献指南见 [AGENTS.md](AGENTS.md)。
