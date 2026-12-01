# ferritls

[English](README.md) | [简体中文](README.zh.md)

ferritls 是纯 Rust 的 [rustls](https://github.com/rustls/rustls)
`CryptoProvider`：密码学核心无 C、无默认启用汇编、无 `unsafe`，按
FIPS 140-3 模块边界组织。它是 `aws-lc-rs`（C/汇编、cmake、编译慢）
与已停更的 `rustls-rustcrypto` 之外一条活跃维护、全程可审计的路线。

## 亮点

- **TLS 1.3 套件**：AES-128/256-GCM、AES-128-CCM（含 CCM_8）、
  ChaCha20-Poly1305
- **TLS 1.2** ECDHE AEAD 套件（默认 `tls12` feature）：AES-128/256-GCM、
  ChaCha20-Poly1305、AES-128/256-CCM（含 CCM_8）；批准子集为
  GCM×4 + CCM M=16×2
- **密钥交换**：X25519、secp256r1、secp384r1、抗量子 **ML-KEM**
  512/768/1024（FIPS 203）与 X25519MLKEM768 混合
- **证书签名**：ECDSA P-256/384、RSA-PSS / PKCS#1 v1.5、Ed25519
- **QUIC** 包保护（RFC 9001，GCM 与 ChaCha 套件）
- **批准模式**（`fips` feature）：仅 NIST 批准算法 + SP 800-90A
  CTR-DRBG + 上电自检
- **国密（RFC 8998）**（`gm` feature，默认关闭）：SM3 / HMAC-SM3 /
  HKDF-SM3（GB/T 32905）、SM4 / SM4-GCM / SM4-CCM（GB/T 32907）、
  SM2 曲线/ECDH/签名/PKCS#8 装载（GB/T 32918），以及
  `TLS_SM4_GCM_SM3` / `TLS_SM4_CCM_SM3` TLS 1.3 套件
  （curveSM2 + sm2sig_sm3）——见 `docs/GM.md`。`default_provider()`
  是混合栈；严格仅国密 profile 使用 `gm_provider()`（SM 套件 +
  curveSM2 + 仅 SM2 认证）。非 FIPS 批准（永不进批准模式）；
  RFC 8998 为 Informational、非 IETF 背书的规范
- 可选 **x86_64 硬件后端**（AES-NI / SHA-NI）：
  [`ferritls-backend-x86_64`](https://crates.io/crates/ferritls-backend-x86_64)，
  独立 crate、运行时注册（FIPS 边界外）
- 测试面：NIST/RFC/CAVP 官方向量、Wycheproof 2300+ 用例、rustls-ring
  交叉互操作、持续 fuzz

## 用法

```toml
[dependencies]
ferritls-rustls = "0.9"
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

详细用法——服务端配置、批准模式、QUIC、reqwest 集成——见
**[API 文档](https://docs.rs/ferritls-rustls)**。

严格 RFC 8998 仅国密 profile（SM 套件 + curveSM2 + 仅 SM2 认证，
无 RSA/ECDSA 回退）：在非 fips 构建中启用 `gm` feature 并使用
`ferritls_rustls::gm_provider()`；`gm` 下的 `default_provider()` 是
混合栈，不是严格 RFC 8998 profile。

### 硬件后端（x86_64，可选）

```toml
[dependencies]
ferritls-backend-x86_64 = "0.9"
```

```rust
// 进程内一次，在构造任何密钥对象之前（仅 x86_64 有内容；
// 其他目标上本 crate 为空，此块可直接裁掉）：
#[cfg(target_arch = "x86_64")]
ferritls_backend_x86_64::install()?;
```

细节——探测/KAT 失败语义、`fips` 构建拒绝、性能数字——见
[`ferritls-backend-x86_64` README](crates/ferritls-backend-x86_64/README.md)。

## 构建要求

默认 feature `simd` 使用标准库 `core::simd`（portable_simd），在
**stable 工具链**上需要 `RUSTC_BOOTSTRAP=1`（本仓库的
`.cargo/config.toml` 已自动提供）：

```bash
export RUSTC_BOOTSTRAP=1    # ① 保留 simd
# 或在 Cargo.toml 中：      # ② 标量回退
# ferritls-core = { version = "0.9", default-features = false }
```

默认 `tls12` feature 与 `simd` 独立。关闭默认 feature 会同时关闭两者；
若要在标量路径保留 TLS 1.2：

```toml
ferritls-rustls = { version = "0.9", default-features = false, features = ["tls12"] }
```

nightly 工具链无需该变量；portable_simd 稳定后此要求自动移除。

## 测试

```bash
cargo test --workspace                 # 全量（加 --all-features 跑 ring 交叉互操作）
cargo test -p ferritls-core --no-default-features   # 标量回退路径
cargo test -p ferritls-rustls --no-default-features --features tls12
cargo test -p ferritls-interop --no-default-features --features tls12
cargo test -p ferritls-core --features fips         # 批准模式门控
cargo test -p ferritls-core --features gm           # 国密原语（默认关闭）
FERRITLS_TEST_NI=1 cargo test -p ferritls-rustls -p ferritls-interop  # x86_64：在 AES-NI/SHA-NI 后端上重跑
cargo clippy --workspace --all-targets -- -D warnings
```

`RUSTC_BOOTSTRAP=1` 已由 `.cargo/config.toml` 提供，stable 上上述命令
可直接运行。完整测试矩阵与约定见 [AGENTS.md](AGENTS.md)。

## 基准测试

criterion 基准覆盖密码原语与进程内 TLS 1.3 全握手（含 rustls-ring 基线）：

```bash
cargo bench -p ferritls-core                         # 原语（aead/hash/ecdh/sign/drbg/kem）
cargo bench -p ferritls-interop --bench handshake    # 全握手 vs ring 基线
cargo bench -p ferritls-backend-x86_64               # 软/Ni 逐记录对照（x86_64）
```

要看三种部署配置——标量软件路径、`core::simd` 软件路径、simd + 已安装
的 x86_64 硬件后端——与 OpenSSL 的差距，运行对照矩阵（Linux，需
OpenSSL 开发库）：自动跑两条构建腿、跨实现逐字节核对输出，并输出
Markdown 报告：

```bash
python3 tools/bench_matrix.py          # 全矩阵 + 报告（约 25 分钟）
python3 tools/bench_matrix.py --quick  # 冒烟档
```

回归基线工作流、方法论（锚点比值、公平性形态）与平台说明见
[docs/BENCHMARKS.md](docs/BENCHMARKS.md)。CI 只对基准做编译冒烟，
实际测量在本地进行。

## FIPS 140-3 状态

ferritls 按 FIPS 140-3 密码模块边界组织（边界 = `ferritls-core`
crate），**尚未通过 CMVP 认证**：一切 `fips()` 钩子返回 `false`，
`fips` feature 表示“按批准模式运行”而非认证声明。批准模式的 TLS 1.2
套件面为 GCM×4 + CCM M=16×2（ChaCha20-Poly1305 与 CCM_8 仅默认模式）。
路线见 [docs/FIPS.md](docs/FIPS.md)。

## 许可

Apache-2.0 OR MIT（见 [LICENSE-APACHE](LICENSE-APACHE) 与
[LICENSE-MIT](LICENSE-MIT)）。贡献者（人类或 AI 代理）请先阅读
[AGENTS.md](AGENTS.md)。
