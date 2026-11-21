# rustls 0.24 双线适配计划（0.10 线）

状态：**P0–P3 完成（2026-11-18 / P3 2026-11-21）**；
P4 起在 `feat/rustls-0.24` 分支继续。

本文档记录 ferritls 对 rustls 0.24 的预适配方案、上游 API 差异、
测试/CI/基准矩阵与各阶段状态。0.24 在撰写时仍是预发布版本
（`0.24.0-dev.3`，2026-11-12），最终发布前必须按 `0.24.0` final
重新核对一次。

## 1. 目标与决策

- **发布线并存**：`ferritls-rustls 0.9.x` 继续服务 rustls 0.23；
  `0.10.x` 服务 rustls 0.24。两条线可以同时存在于一个依赖图中。
- **不支持 0.22**：0.22.4 是 2024-04 的最后一版，此后没有安全修复；
  且缺少 ML-KEM / X25519MLKEM768、`SupportedKxGroup::start_and_complete`、
  QUIC multipath、各 `fips()` 钩子和进程默认 provider。0.22 的适配
  会是一套能力降级的独立实现，不纳入本计划。
- **独立分支**：0.24 在 `feat/rustls-0.24` 开发；0.24.0 final 后
  `main` 切到 0.10 线，`v0.9` 作为 0.23 维护分支。
- **workspace 统一 0.10**：core 增加只读 RSA 公钥 accessor，随
  `0.10.0` 一起发布；现有 `cargo publish` 拓扑保持不变。
- **真 ticketer**：实现 `TicketRotator` + AES-256-GCM 的 stateless
  ticket，而不是 no-op 占位。
- **全量 interop / CI / 基准**；唯一明确例外是 reqwest（其 0.12/0.13
  仍依赖 rustls `^0.23`，无法在 0.24 provider 上做应用层验证）。

## 2. 上游事实（0.24.0-dev.3）

以下事实来自 rustls 0.24.0-dev.3 源码与编译探针，不是仅凭文档推断。

### 2.1 `CryptoProvider`

0.23 的 5 个字段：

```text
cipher_suites / kx_groups / signature_verification_algorithms /
secure_random / key_provider
```

0.24 变为 7 个字段：

```text
tls12_cipher_suites / tls13_cipher_suites / kx_groups /
signature_verification_algorithms / secure_random / key_provider /
ticketer_factory
```

- 两个套件列表都是 `Cow<'static, [&'static ...]>`；ferritls 只提供
  TLS 1.3，`tls12_cipher_suites` 取空 `Cow::Borrowed(&[])`。
- `fips()` 返回 `pki_types::FipsStatus`，不再是 `bool`。
- `install_default()` / `get_default()` 被移除；`ClientConfig::builder`
  与 `ServerConfig::builder` 直接接收 `Arc<CryptoProvider>`。
- `ticketer_factory` 是必填字段；0.23 的 provider 没有对应字段。

### 2.2 记录层

- `MessageEncrypter` / `MessageDecrypter` 改为
  `RecordEncrypter` / `RecordDecrypter`。
- 加密入口把完整 wire-format record（含 5 字节头）写入
  `&mut Vec<u8>`；解密入口接收 `Record<InboundOpaque>` 并返回
  `Record<&[u8]>`。
- `make_tls13_aad` 增加 `ContentType` / `ProtocolVersion` 参数。
- `Tls13CipherSuite` 新增 `protocol_version: &'static Tls13Version`。
- `Tls13AeadAlgorithm::fips()` 返回 `FipsStatus`，并新增默认
  `iv_len()`。

### 2.3 密钥交换

- `SupportedKxGroup::start()` 返回 `StartedKeyExchange`，不是
  `Box<dyn ActiveKeyExchange>`；经典组用
  `StartedKeyExchange::Single(...)` 包装。
- KEM/hybrid 仍使用 `start_and_complete()`；ferritls 的
  X25519MLKEM768 与纯 ML-KEM 组逻辑不变。
- `fips()` 返回 `FipsStatus`。
- `NamedGroup` / `SupportedKxGroup` / `ActiveKeyExchange` /
  `SharedSecret` 位于 `rustls::crypto::kx`。

### 2.4 签名与证书

- `KeyProvider::load_private_key()` 返回 `Box<dyn SigningKey>`，
  0.23 返回 `Arc<dyn SigningKey>`。
- `Signer::sign(self: Box<Self>, ...)` 消费签名器；0.23 是
  `sign(&self, ...)`。
- `SigningKey::public_key()` 在 0.24 是必填方法，返回
  `Option<SubjectPublicKeyInfoDer<'_>>`。
- **关键行为变化**：0.24 的 `Credentials::new` 在
  `public_key() == None` 时返回
  `Error::InconsistentKeys(InconsistentKeys::Unknown)`。
  因此 `with_single_cert` / `with_client_auth_cert` 会失败；ferritls
  必须为 ECDSA / RSA / Ed25519 全部生成 SPKI。
- `SigningKey` 不再有 `algorithm()`；`any_ecdsa_type` 的内部过滤
  需要改为私有 `KeyKind` 或解析阶段分支。
- `with_single_cert` / `with_client_auth_cert` 接收
  `Arc<Identity<'static>>`，不是 `Vec<CertificateDer>`。

### 2.5 证书验证

0.24 对验证器 trait 做了重构级改动：

- `rustls::client::danger::ServerCertVerifier` →
  `rustls::verify::ServerVerifier`；
- `verify_server_cert` → `verify_identity`，返回
  `VerifiedIdentity::assertion(...)`；
- 签名验证入口改为 `SignatureVerificationInput { message, signer, signature }`；
- 新增 `hash_config`、`request_ocsp_response`、
  `supported_certificate_types`；
- `WebPkiServerVerifier::builder(Arc<RootCertStore>, &CryptoProvider)`、
  `WebPkiClientVerifier::builder(Arc<RootCertStore>, &CryptoProvider)`；
- 客户端 `with_no_client_auth()` 现在返回 `Result`。

### 2.6 QUIC

- `PacketKey::encrypt_in_place` / `decrypt_in_place` 多一个
  `path_id: Option<u32>` 参数；`*_for_path` 方法被移除。
- `Nonce::quic(path_id, &Iv, pn)` 替代 `Nonce::for_path`。
- `quic::Suite` 字段改为 `{ inner, quic }`，且 `#[non_exhaustive]`；
  外部测试用 `Suite::try_from(&Tls13CipherSuite)` 构造。
- `quic::Algorithm::fips()` 返回 `FipsStatus`。

### 2.7 依赖与生态

- rustls 0.24 不再自带 ring/aws-lc provider；交叉互操作使用独立
  `rustls-ring 0.24.0-dev.3`（仅 dev-dependency）。
- `rustls-pki-types` 升到 1.16；`rustls-webpki` 为
  `0.104.0-alpha.8`（预发布，证书验证行为需以 interop 回归为准）。
- reqwest 0.12/0.13 仍锁 rustls `^0.23`，0.24 线跳过 reqwest 测试。

## 3. 版本与分支

| 项目 | 0.9 线 | 0.10 线（本分支） |
|---|---|---|
| rustls | 0.23.x | `=0.24.0-dev.3`（final 后改 `0.24`） |
| ferritls-rustls | 0.9.x | 0.10.0-alpha.0（final 后 0.10.0） |
| workspace version | 0.9.1 | 0.10.0-alpha.0 |
| 分支 | `main` / `v0.9` 维护 | `feat/rustls-0.24` |
| interop reqwest | 保留 | 移除 |
| 交叉参照 | rustls 内置 ring | `rustls-ring 0.24` |

0.24.0 final 发布后：

1. 去掉 dev pin，`rustls = "0.24"`；
2. 版本升 `0.10.0`，刷新 `Cargo.lock`；
3. 全量 CI + 基准复验；
4. 打 `v0.10.0`，`main` 切到 0.10 线；
5. 从最后的 0.23 提交拉 `v0.9` 维护分支。

## 4. 工作包与状态

### P0：基线准备（完成 2026-11-18）

- [x] 建立 `feat/rustls-0.24` 分支，基线提交 `45c894e`。
- [x] workspace 版本改 `0.10.0-alpha.0`。
- [x] `rustls = "=0.24.0-dev.3"`，features `["std", "webpki"]`。
- [x] 新增 `rustls-ring = "=0.24.0-dev.3"` 作为 interop dev-dep。
- [x] 0.10 interop 移除 `reqwest` 与 `tests/reqwest.rs`。
- [x] 0.9 线基线：`cargo test --workspace --locked` 全绿
      （仅保留一个既有的 ignored doctest）。
- [x] 0.9 线 handshake criterion 基线：
      `--save-baseline rustls-023`。
- [x] 生成本分支 `Cargo.lock`。

P0 结束时 0.10 线**不保证可编译**：adapter 仍引用 0.23 API，
`cargo check -p ferritls-rustls --locked` 报 32 个预期错误（Record*
层、SPKI、FipsStatus、QUIC path_id、模块路径等），全部由 P1 处理。
这是预适配分支的预期状态。

### P1：适配层（完成 2026-11-18）

- [x] core：`rsa::SigningKey::public_key_pkcs1_der()` + SPKI BIT STRING
      对照测试；不触及私钥 CRT 分量。
- [x] `provider.rs`：0.24 的 7 字段、`Cow`、`ticketer_factory`。
- [x] `kx.rs`：`StartedKeyExchange`、`crypto::kx`、`FipsStatus`。
- [x] `sign.rs`：`Box`、`sign(Box<Self>)`、全算法 SPKI、
      去 `algorithm()`。
- [x] `verify.rs`：`WebPkiSupportedAlgorithms::new`。
- [x] `random.rs`：`FipsStatus`。
- [x] `quic.rs`：`path_id`、`Nonce::quic`、`Suite::try_from`。
- [x] `cipher.rs`：record 层重写；GCM/ChaCha/CCM 全套件
      0/1/1350/16384 B、短记录、标签篡改测试。
- [x] `ticketer.rs`：`TicketRotator` + AES-256-GCM `AeadTicketer`；
      往返/篡改/错误 key_name/超长/随机输入测试。
- [x] `lib.rs`：0.24 builder 文档、无 `install_default`、
      `FipsStatus::Unvalidated` 语义。

P1 验证结果（本机）：

- `cargo test -p ferritls-core --locked`：全绿。
- `cargo test -p ferritls-rustls --locked`：26 lib + 21 api + 4 doc
  全绿。
- `cargo test -p ferritls-rustls --locked --no-default-features`：全绿。
- `cargo test -p ferritls-rustls --locked --features fips`：全绿。
- `cargo clippy -p ferritls-rustls --locked --all-targets -- -D warnings`：
  全绿。
- `cargo test -p ferritls-rustls --test api public_key_spki_matches_core_all_key_types`：
  P-256/P-384/Ed25519/RSA SPKI 与 core 公钥逐字节一致。

P1 **不包含** interop 端到端握手：rustls 0.24 的连接 API 也改成了
sans-I/O 形态（`Connection::read_tls` / `MessageHandler` / `write`），
`ferritls-interop` 的端口属于 P2。0.10 线在 P1 结束时 adapter 自身
可编译、可单测，但 `cargo test --workspace` 仍会因 interop 的 0.23
调用而失败。

### P2：全量 interop（完成 2026-11-18）

- [x] `common/mod.rs`：`ServerVerifier` / `ClientVerifier` 新 trait、
      `Identity`、`rustls-ring` 的 `DEFAULT_PROVIDER`、
      `with_no_client_auth` 的 `Result` 处理。
- [x] 新增阻塞式 `TlsStream` 驱动层：把 0.24 的
      `ClientHandshake`/`ServerHandshake` 状态机与 `MessageHandler`
      封装成 `Read + Write`，测试语义与 0.23 `StreamOwned` 对齐。
- [x] `interop.rs` / `interop_ni.rs`：套件 × 组 × 证书类型矩阵
      （19 + 8 用例）。
- [x] `webpki.rs`：0.24 verifier builder + 真实 P-256/RSA/Ed25519/P-384
      链（12 用例）。
- [x] `mtls.rs`：`WebPkiClientVerifier::builder(roots, &provider)` 新
      builder（3 用例）。
- [x] `session.rs`：adapter ticketer（`TicketRotator` +
      AES-256-GCM）、KeyLog、CCM `extract_keys` Err（5 用例）。
- [x] `quic.rs` / `common/quic.rs`：迁移到 `QuicEvent` 事件流 API
      （`Message` 按事件层级保护、`KeyChange` 升级密钥），三套件
      自互操作 + ring 交叉 + CCM 拒绝（4 用例）。
- [x] `failures.rs` / `records.rs` / `negotiation.rs`：记录层失败
      注入、16 KiB/分片、套件偏好与 fips/TLS 1.2 协商面拒绝
      （8 + 3 + 7 用例）。
- [x] `reqwest.rs`：不在 0.10 线。

#### P2 实现注记（修订前必读）

- **握手后首读必须先消费 `VecInput` 缓冲**：TLS 1.3 客户端
  Finished 与首条应用数据可能合并在同一 TCP 段；`TlsStream` 若
  直接读套接字会丢弃已缓冲的应用记录并双向阻塞（并发测试下必现）。
  `fill_plain` 现按「缓冲非空先跑 `read_tls`，无进展才读套接字」
  推进。
- **错误路径的 fatal alert 在 `tls` 输出缓冲中**：`process` /
  `choose_config` 返回 `Err` 时 alert 已追加到调用方的 `tls` Vec，
  驱动层必须在返回错误前 `write_all` 送出，否则对端只看到 EOF
  （协商面负例曾因此报 `eof during client handshake`）。
- **协议版本面由套件列表决定**：0.24 没有
  `with_safe_default_protocol_versions`；TLS 1.2-only 客户端 =
  provider 的 `tls13_cipher_suites` 清空（ring 套件）。
- **服务端偏好**：`ServerConfig::cipher_suite_selector` 换成
  `&rustls::server::PreferServerOrder`（对应 0.23 的
  `ignore_client_order = true`）。
- **ticketer 接线**：`CryptoProvider::ticketer_factory` 在
  `0.24.0-dev.3` 尚未被 `ServerConfig` builder 消费；会话恢复测试
  显式 `server_cfg.ticketer = Some(TICKETER_FACTORY.ticketer()?)`，
  final 发布后需复核该接线是否已自动化。

P2 验证结果（本机）：

- `cargo test --workspace --locked`：全绿（连跑两轮）。
- `cargo test --workspace --locked --all-features`：全绿。
- `cargo test -p ferritls-interop --locked --no-default-features`：
  全绿。
- `FERRITLS_TEST_NI=1 cargo test -p ferritls-rustls -p ferritls-interop`：
  全绿（AES-NI + SHA-NI 腿）。
- `cargo clippy -p ferritls-interop --tests --locked -- -D warnings`：
  全绿；`cargo fmt --all --check`：通过。

0.10 线 interop 用例计数：failures 8 + interop 19 + interop_ni 8 +
mtls 3 + negotiation 7 + quic 4 + records 3 + session 5 + webpki 12
= **69**。`cargo bench` 目标（P3）尚未迁移。

### P3：基准（完成 2026-11-21）

- [x] `handshake` / `handshake_ni` 端口：bench 支持层改为
      sans-I/O 方向缓冲驱动（`SliceInput` 交替推进两端，无线程/系统
      调用）；`handshake_ni` 仍独立二进制安装 AES-NI/SHA-NI。
- [x] 新增 `records` 记录层微基准：真实握手后
      `dangerous_extract_secrets()` 取 client tx / server rx 的
      `AeadKey`/`Iv`，直接驱动 `RecordEncrypter`/`RecordDecrypter`；
      GCM-128 / ChaCha20-Poly1305 / CCM M=16 / CCM_8，1350 B 与
      16 KiB。CCM 无 traffic-secret 变体，用固定测试密钥。
- [x] `openssl_matrix` 复核：`tools/bench_matrix.py --quick` 两腿
      三配置 × OpenSSL 3.5.9，跨实现交叉自检 all green。
- [x] 同机同工具链保存 `rustls-024` / `rustls-024-records` 基线
      （0.9 的 `rustls-023` 基线来自 P0）。

握手均值（软件路径，同机）：

| 用例 | 0.23 | 0.24 | 变化 |
|---|---|---|---|
| ferritls-x25519 | 973.22 µs | 954.66 µs | −1.9% |
| ferritls-x25519-mlkem768 | 1.1647 ms | 1.1430 ms | −1.9% |
| ferritls-p256 | 2.5783 ms | 2.5478 ms | −1.2% |
| ring-baseline-x25519 | 115.52 µs | 112.80 µs | −2.4% |

记录层（默认档）：GCM-128 21.25/21.15 µs @1350 B、233.94/233.88 µs
@16 KiB；ChaCha 1.66 µs / 16.9 µs；CCM 85.4–85.7 µs / 1.044 ms；
CCM_8 同 CCM。完整表格与复跑命令见 `docs/BENCHMARKS.md` §5.8。

**方法学差异**：0.24 握手驱动是 sans-I/O 方向缓冲（无 0.23
`complete_io` 的 PipeEnd/Mutex 与系统调用）；两线数值差异应视为
「协议栈 + 驱动」合计，不单独归因于 provider。

### P4：CI、文档、发布

- 复制现有 CI job 集到 0.10 线；`semver-checks` 暂以
  `0.10.0-alpha.0` 为基线或延后。
- 更新 `AGENTS.md` §4/§5、`docs/ARCHITECTURE.md`、`docs/FIPS.md`、
  `docs/ROADMAP.md`、README。
- 0.24.0 final 后重跑、打 tag、发布。

## 5. 测试与验收矩阵

### 单元/适配层

- provider 字段数、套件/组清单、`FipsStatus::Unvalidated`。
- record 层：GCM/ChaCha/CCM 全套件，0/1/16 KiB 边界，短记录、
  截断、标签篡改、inner content type、CCM M=8/16。
- SPKI：P-256/P-384/Ed25519/RSA 全部经
  `with_single_cert` 一致性检查。
- ticketer：往返、篡改、错误 key_name、超长、截断、空票据、
  随机输入零 panic。
- QUIC：RFC 9001 A.1/A.2/A.3/A.5、multipath `path_id` 分离、
  `Forbidden` 路径、CCM 无 QUIC。

### interop

- ferritls ↔ ferritls、ferritls ↔ rustls-ring 0.24。
- TLS 1.3 全握手、mTLS、webpki 真实链、会话恢复 + KeyLog、
  记录层边界、坏记录失败路径、TLS 1.2-only 拒绝。
- 不覆盖：reqwest（外部仍锁 0.23）。

### CI

- `fmt` / `clippy -D warnings` / `test` / `test-scalar` /
  `test-ni` / `test-avx` / `bench-build` / `msrv` / `fuzz` /
  `deny` / `audit` / `coverage` / `docs` / `publish`。
- `test-ni` 按 `/proc/cpuinfo` 探测，缺失时显式跳过。
- CI 预算逼近 10 分钟时先拆 job，不直接升 runner 档。

### 基准

0.9 线基线（2026-11-18，`45c894e`，软件路径，
`cargo bench -p ferritls-interop --bench handshake -- --save-baseline rustls-023`）：

| 用例 | 时间 |
|---|---|
| ferritls-x25519 | 973.22 µs |
| ferritls-x25519-mlkem768 | 1.1647 ms |
| ferritls-p256 | 2.5783 ms |
| ring-baseline-x25519 | 115.52 µs |

0.10 线完成后用同名 bench ID、同机同参数保存 `rustls-024`，
在 `docs/BENCHMARKS.md` 记录前后对比；record 层微基准单独列出。

## 6. 风险

- **0.24 dev.3 → final 漂移**：P1 完成后需按 final 重新 diff/编译。
- **验证器 trait 重构**：interop 的 `AcceptAll` 与 webpki builder
  是主要工作量，不是机械替换。
- **webpki alpha**：`rustls-webpki 0.104.0-alpha.8` 的错误类型与
  验证行为可能变化；真实链测试是回归防线。
- **reqwest 缺口**：0.24 线无法通过 reqwest 做应用层验证；0.9 线
  继续保留该测试。
- **CI 预算**：0.24 + rustls-ring + webpki alpha 冷构建更重。
- **ticketer 安全**：`decrypt` 是攻击者可控入口；必须常数时间、
  先验后出、零 panic。
- **core accessor**：只暴露公开 `n/e`，但属于 FIPS 边界代码变更；
  随 0.10.0 快照记录。

## 7. 参考

- rustls `0.24.0-dev.3` 源码（2026-11-12）。
- `rustls-ring 0.24.0-dev.3` 源码（ticketer/cipher/verifier 参考）。
- `rustls-pki-types 1.16.0`、`rustls-webpki 0.104.0-alpha.8`。
- 本仓 `AGENTS.md` §4（rustls 对接事实）、§5（安全纪律）、
  §6（测试体系）。
