# ferritls 路线图（M0–M8）

每个里程碑的出口条件 = “实现 + 向量核对 + 测试 unignore 全绿 + CI 绿”，
缺一不可（AGENTS.md §6.2）。已完成轮次只保留**结论与关键数字**：
验收过程细节不留档，基准数字的权威记录在 `docs/BENCHMARKS.md`，
实现陷阱在 AGENTS.md §9 注记。

| 里程碑 | 内容 | 状态 |
|---|---|---|
| M0 | 脚手架/CI/文档/骨架/向量测试预置 | 完成（2026-09） |
| M1 | SHA-2 + HMAC + HKDF | 完成（2026-09） |
| M2 | AES + GCM + CCM + ChaCha20-Poly1305 | 完成（2026-09） |
| M3 | X25519 + P-256/384 ECDH | 完成（2026-09） |
| M4 | ECDSA + RSA + Ed25519 + DER 解析（M4c 私钥盲化） | 完成（2026-09） |
| M5 | CTR-DRBG + 上电自检 + 零化审计 | 完成（2026-09） |
| M6 | rustls 集成 + 互操作矩阵 | 完成（2026-09） |
| M7 | 发布 0.1 + 批准模式打磨 + ACVP 预演 | 完成（2026-09） |
| P1/P1.5 | 性能轮：stable 自动向量化 | 完成（2026-09-08） |
| P2 | portable_simd 轮（`simd` 默认 feature） | 完成（2026-09-08） |
| M8.1/8.2 | x86_64 后端（AES-NI/CLMUL + SHA-NI） | 完成（2026-09-13） |
| M8.3/8.4 | SHA-3/SHAKE + ML-KEM 三参数集 + 混合/纯组 | 完成（2026-09-15） |
| M8.5 | QUIC 包保护（RFC 9001） | 完成（2026-09-15） |
| 参数化收口轮 | SHA-3 全家族、HKDF API 宏化、CCM 全 M + CCM_8 套件 | 完成（2026-09-17） |
| CI/发布加固 + 测试加固轮 | CI 全线 `--locked`、MSRV 1.88 门禁、publish needs 全门禁（当时 GitHub Environments 人工批准）；Wycheproof AEAD 入库、自检 KAT 16→20、mTLS/会话恢复/记录层/协商测试、fuzz 种子补全（策略已收敛入 AGENTS §6/§7） | 完成（2026-10） |
| 测试完备性轮 | 权威实现对照（OpenSSL/BoringSSL/aws-lc）驱动的测试补齐 + 三处修复；详见下节 | 完成（2026-11-05） |
| CI 迁移 | GitHub Actions → Codeberg/Forgejo Actions（`.forgejo/workflows/ci.yml`）；只保留 Linux x86_64，Windows/macOS 退出 CI；按 `codeberg-tiny`/`small`/`medium` 硬限制分配 job | 完成（2026-11-06） |
| CI 迁移首轮修正 | 托管 runner 无 SHA-NI → Ni 腿按 `/proc/cpuinfo` 显式跳过；`test-avx`/`test-variants` 固定 medium；artifact 改用 Forgejo 补丁版 upload-artifact（上游 v4 报 GHES 错误）；`cargo-semver-checks` 改预编译安装（源码编译超时） | 完成（2026-11-06） |
| CI 测试拆分 | `test-variants` 拆为 `test-scalar` / `test-ni` / `bench-build`，各自独占 runner，避免同一 runner 连续编译标量、默认/Ni、bench 三套配置超过 10 分钟 | 完成（2026-11-08） |
| CI 迁回 GitHub | Codeberg/Forgejo Actions → GitHub Actions（`.github/workflows/ci.yml`）；恢复 Dependabot 与 GitHub Environments 发布批准；只保留 Linux x86_64 | 完成（2026-12-02） |
| M8.6 | TLS 1.2（10 AEAD 套件，`tls12` 默认开启） | 完成（2026-11-21） |
| M8 余项 | aarch64 后端；候选 X448 / P-521 / Ed448 | **未排期** |
| M9.1 | 国密 SM3 + HMAC/HKDF-SM3（`sm` feature，见 docs/SM.md） | 完成（2026-11-27） |
| M9.2 | 国密 SM4 + SM4-GCM/CCM（GCM 引擎泛化） | 完成（2026-11-27） |
| M9.3 | 国密 SM2 曲线/ECDH/签名/密钥装载（core，`sm` feature） | 完成（2026-11-30） |
| M9.4 | RFC 8998 适配层集成 + Tongsuo 握手仲裁 | 完成（2026-12-01） |
| rustls 0.24 双线（0.11 线） | 0.24.0-dev.3 预适配：0.9/0.10/0.11 发布线、core RSA 公钥 accessor、真 ticketer、全量 interop/CI/基准 | **进行中**：P0–P3 完成（适配层+全量 interop+基准/`rustls-024` 基线），并已合入 M8.6/M9；P4 见 `docs/RUSTLS-024.md` |

## 测试完备性轮（完成 2026-11-05）

以 OpenSSL / aws-lc / BoringSSL 的测试实践为参照（源码研究结论沉淀在
docs/VECTOR-PROVENANCE.md「2026-11-05 修订说明」），补齐测试面并修复
三处缺陷：

**修复（行为变更，文档先行）**

- HKDF-Expand 拒绝 PRK < HashLen（RFC 5869 §2.3；此前静默接受）。
- RSA 装载校验补强至 BoringSSL 解析期层级：CRT 分量下界 ≥2、
  d ↔ CRT 一致、e·d ≡ 1 mod (p−1)/(q−1)（素性等生成期检查按分层
  决策不纳入）；verify_pss 按 RFC 8017 严格解码任意盐长（原固定
  hLen，Wycheproof pss_misc 参数变体驱动）。
- `fields::from_bytes_le_mod` 条件减漏归约真实算术缺陷（倍增移位出
  carry 分支；由新增超长导入 oracle 拦截，定长 oracle 触发窗口
  ~2⁻²⁴/步故此前未暴露）。
- 测试 harness 缺陷修复：三个 Ni 测试二进制的 `setup()` 曾把
  "重复安装 Err(Unsupported)" 误当"CPU 不支持"跳过——每二进制仅
  1 个测试真正跑 Ni 路径（约 14 个测试静默空转）；改 `OnceLock`
  缓存式安装 + 双安装拒绝测试 + `installed_*` 可观测断言。

**向量/语料入库（+2100 用例）**

- Wycheproof 新模块 15 文件：HMAC（全量，含 520-bit 超块密钥）、
  HKDF（含 255·HashLen+1 超限负例）、AES-CCM（全参数矩阵 +
  越界参数拒绝）、RSA 3072/4096 验证、rsa_pss_misc 盐长变体、
  rsa_pkcs1_*_sig_gen 签名侧 KAT。
- 完整 CAVP SHAVS/SHA3VS：SHA-2/SHA-3 长消息 + 蒙特卡洛（各 100
  检查点 1000 迭代官方算法复算）+ SHAKE 长消息；tests/sha2.rs:78
  既有 TODO 完成。NIST SP800-38C CCMVS（经 OpenSSL 转载）补齐
  2026-09-07 修订所记缺口。
- 攻击者语料：OpenSSL d2i-tests + BoringSSL fuzz corpus 精选 41 文件
  逐文件钉住；全量 438 文件一次性烟测（全部解析/验证入口）零 panic。

**测试面扩充（约 +130 测试）**

- core：DER 原语/PKCS#8 分支/RSA 结构变异扫描矩阵、各算法错误变体
  钉住（ChaCha 短输入、X25519/EC 点错误变体、ECDSA/Ed25519 边界、
  HMAC 密钥边界、DRBG 熵边界、CCM Any 边界、SHAKE rate 跨界）、
  fields 超长 oracle + invert 退化锚、ops/policy/selftest（含 per-KAT
  失败归因，对应 aws-lc/BoringSSL break-KAT 负测试传统）。
- 适配层（+21）：choose_scheme 负例与 PREFERRED 顺序、签名→core
  验证往返、经典 ECDH 恶意对端、KeyLoader/any_ecdsa_type、HMAC/哈希
  适配器 KAT、QUIC AES-256 全路径、verify.rs alg-ID 表与 pki-types
  `alg-*.der` 权威字节逐字节一致（12/12）。
- interop（+12）：损坏/截断记录失败路径（驱动 MessageDecrypter 短
  记录 guard，DecryptError→bad_record_mac 钉住）、TLS 1.2-only 协商
  （M8.6 已从拒绝翻转为成功）、CCM 数据面/恢复/secret 提取 Err 面。

**依赖安全补丁（lock-only）**：RUSTSEC-2026-0382（rustls-webpki
0.103.15 → 0.103.16）与 RUSTSEC-2026-0346/0347/0348/0349（rustls
0.23.45 → 0.23.46）——仅 Cargo.lock 升级（M8.4 修 RUSTSEC-2026-0285
同模式），全测试矩阵复验绿。

**顺带修复**：der.rs `read_tlv` 的 32 位 usize 溢出 panic 路径
（4 字节长形式近 u32::MAX 时先加后比回绕；改减法方向比较，64 位
行为不变）——RSA/DER 对抗矩阵测试过程中的潜在缺陷发现。

## M7 — 发布 0.1 与 FIPS 就绪（完成 2026-09）

注记（被测试文件引用的要点）：

- RFC 8448 §3 密钥调度以外部真值锚定；**记录级字节重放不可行**
  （rustls 未暴露足够的记录层注入点，只能在 provider 层核对全链
  派生值），详见 tests/schedule_rfc8448.rs 文档。
- Wycheproof 2349 用例入库，暴露并修复 der.rs 宽容解析与 Ed25519
  x=0 符号位两处缺陷。
- webpki 真实证书链校验暴露并修复 verify.rs 的 AlgorithmIdentifier
  编码语义（= SEQUENCE 内容，非完整 DER）。
- M4c：RSA 私钥运算乘法盲化（rᵉ 预盲 / r⁻¹ 去盲 + Garner 回绕
  常数时间化）。
- crates.io 发布自动化：推 tag `v*`（或手动 dispatch）→ 全量门禁 →
  单次 `cargo publish`（cargo 1.90 起 workspace 一次发布，core →
  backend → rustls 拓扑序）；前置 = 仓库 secrets 的 CARGO_REGISTRY_TOKEN；
  v0.1.0–v0.6.0 已经 tag 触发发布；硬件后端 `ferritls-backend-x86_64`
  自 v0.9.0 起纳入发布（与 core/rustls 同版本号、同 tag）。

## P1/P1.5 — 性能轮：stable 自动向量化（完成 2026-09-08）

零 `unsafe`、零新依赖、零 feature 开关（当时 `std::simd` 仍
nightly-only，不能作默认 feature——该判断后被 P2 轮以用户指令推翻）。
落地项：AEAD 输出 bulk-XOR、GHASH 瞬态 H 倍数 4-bit 表（公开索引，
用完零化）、ChaCha20 四块批处理 + Poly1305 流式吸收、64-lane 位切片
AES 批量加密、单块 SubBytes 16 宽单次掩码扫描、DRBG 批量 CTR、
Poly1305 4 块分组吸收、GCM 标签常数时间比较。

出口条件：全向量套件 / Wycheproof / interop 矩阵**一行不改且全绿** +
常数时间声明 + 基准前后数字（`cargo run -p ferritls-interop
--release --example perf`，同机对比）：

| 项目 | 基线 | P1.5 后 | 提升 |
|---|---|---|---|
| AES-128-GCM seal 1 KiB | 2.68 MB/s | 42.2 MB/s | 15.7× |
| AES-128-GCM seal 16 KiB | 2.71 | 55.6 | **20.5×** |
| AES-256-GCM seal 16 KiB | 1.95 | 44.0 | **22.6×** |
| AES-128-CCM seal 16 KiB | 1.41 | 14.2 | **10.0×** |
| ChaCha20-Poly1305 seal 16 KiB | 451 | 620 | 1.4× |
| SHA-256 16 KiB | 357 | 368 | —（未动，2026-09-17 收口，见 BENCHMARKS §5.6） |
| AES-128 单块加密 | 2.72 | 17.9 | **6.6×** |

实测回退（教训已收敛进 AGENTS §9 注记）：单块走位切片电路慢 2×
（lane 占用 1/64）；代数 S-box（x^254 链）替代掩码扫描慢 12%。
**位切片收益来自 lane 填充率，批量才有意义。**

## P2 — portable_simd 轮（`simd` 默认 feature，完成 2026-09-08）

决策（用户指令，推翻 P1 判断）：`simd` 成为默认 feature，stable
工具链经 `RUSTC_BOOTSTRAP=1` 编译 `#![feature(portable_simd)]`
（stable rustc 1.98.1 本机实证）；标量路径（P1/P1.5 代码）原样保留
= 永久回退 + 双 oracle 基线；portable_simd 稳定后拆 env、代码不动。
约束集见 AGENTS §5.5（safe-only、零新依赖、无运行时分发、档位选择
不依赖秘密）。

设计：AES 位切片电路按 `Plane` trait 泛型化（`u64` 与 `Simd<u64,L>`
共享同一份电路源码；批量档 64/128/256/512 按公开请求块数取最小浪费
档，n≤64 走 u64 档零回退）；ChaCha20 通道按 `cfg(target_feature)`
三档（AVX-512 16 块 / AVX2 8 块 / 基线 4 块，每档状态 ≈16 个向量
寄存器）。

最终矩阵（Zen 4，seal MB/s；括号 = 对 P1.5 基线倍数；本机
AMD Ryzen 9 7900X）：

| 基准 | P2 默认 | +avx2 | +avx512 |
|---|---|---|---|
| AES-128-GCM 1 KiB | 39.6–43.2（噪声带） | 43.9 | 45.0 |
| AES-128-GCM 16 KiB | 71.7（1.31×） | 102.6（**1.80×**） | 154.4（**2.68×**） |
| AES-256-GCM 16 KiB | 59.4（1.36×） | 88.0（**1.97×**） | 142.4（**3.19×**） |
| AES-128-CCM 16 KiB | 15.1（1.11×） | 19.9（1.17×） | 20.1（1.30×） |
| ChaCha20-Poly1305 1 KiB | 852（1.54×） | 1202（2.25×） | 1087（1.57×） |
| ChaCha20-Poly1305 16 KiB | 984（1.62×） | 1488（**2.55×**） | 1363（1.73×） |

要点：

- 默认基线也提升 31–62%——P1 的数组形态连 SSE2 都未被 LLVM
  向量化满；自动向量化在宽 ISA 下几乎不加宽，这正是显式向量化的空间。
- 实测回退第三例：单块 SubBytes 显式 `u8x16` 掩码扫描慢 2.5×
  （`Mask::select` 掩码↔向量往返未被消除）——**portable_simd 的
  `select` 不可假设折叠为 AND，涉掩码热路径先实测**。
- 移植中被标量 oracle 拦截一个真 bug：`(v<<r)|(v>>r)` 仅 r=16 自对偶
  时凑巧正确，必须 `(v<<r)|(v>>(32−r))`。
- CCM 基准方差 ±25%（串行 CBC-MAC 打满单核 + boost 时钟衰减），
  矩阵取固定顺序单轮首值。
- SHA-256 的 +avx512 回归（354→223 MB/s，后 +75%→+65%）是 LLVM
  自动向量化决策漂移、非本轮引入，列已知容忍项（BENCHMARKS §5.5–5.7）。

## M8 — 发布后方向（按需排期）

余项（动手前先补写出口条件）：

- **aarch64 后端**：NEON/FEAT_AES 等，对齐 x86_64 后端的 ops 模式。

TLS 1.2 已细化为 M8.6（见下）。

### 候选余项（未排期；动手前先按本条目细化并补全出口条件）

- **X448**（RFC 7748）：`fp_field!` 新增 Fp448（8 limbs）→ 蒙哥马利
  阶梯复用 x25519 形态（钳制常量与位宽参数化）→ RFC 7748 §5.2/§6.1
  向量 + Wycheproof → kx.rs `NamedGroup::X448`（0x1E）+ 互操作。
  批准状态：非批准（SP 800-52r2 只许经 ML-KEM 混合进入批准模式）。
- **P-521**（含 `ecdsa_secp521r1_sha512`）：Fp521/Fp521Scalar
  （9 limbs，521 = 64×8 + 9，最高 limb 非全宽位掩码）→ `sw_curve!`
  实例 → RFC/Wycheproof ECDH+ECDSA 向量 → kx/verify/sign 三处接线。
  批准状态：批准（SP 800-52r2 允许面含 P-521）。
- **Ed448**（RFC 8032）：Goldilocks 域 GF(2^448−2^224−1) +
  SHAKE-256（已有）→ RFC 8032 §7.3/§7.4 向量 → verify/sign 接线。
  批准状态：非批准（FIPS 186-5 不含 EdDSA）。

三项共同前置：`fp_field!` 对非整字位宽素数（521、448）的支持论证
（Montgomery 域常量推导、limb 布局、高位掩码不变式）——先在分支上
完成域算术原型并跑穷举/性质测试，再进入向量接线。

### M8.1 intrinsics 后端（AES-NI + CLMUL，完成 2026-09-13）

core `ops` 分发接线 + 新 crate `ferritls-backend-x86_64`（仅 x86_64，
unsafe 限于唯一叶子模块 + kernel 单点 trampoline，零依赖）+
`ops::install()` 应用侧显式注册 + 安装 KAT + 批准模式拒绝（有测试
守护）。出口全绿：core 既有向量零改动、Ni 路径 McGrew–Viega 向量
锚定 + 2000 组软/Ni 差分、`--features fips` 下 install 拒绝。

关键教训：kernel 必须 `#[target_feature]` 直调 intrinsic（从无
feature 上下文调用不得内联，103 处真实 callq 吃光收益）；直调化后
GCM 原语再提 5.2–6.6×。数字见 BENCHMARKS §5.1/§5.2（Ni 对软件路径
~750–980×）。CCM/ChaCha/P-256/Ed25519 加速与 aarch64 不在本节范围。
随 v0.9.0 起纳入 crates.io 发布（与 core/rustls 同版本号、同 tag；
发布不改变 FIPS 边界，见 docs/FIPS.md §1）。

### M8.2 SHA-NI 后端（完成 2026-09-13）

`ShaNi` token（探测 sha + ssse3 + sse4.1 三条）+ `HashOps` 函数分发
（对象分发形态因 HKDF 短命实例 +2.3% 被零回归门否决）：流式
SHA-256 ~6×、HKDF ~5×、X25519 握手双 Ni ~2.35×（BENCHMARKS §5.1）。
KAT 通过后才 `bind_token`。

### M8.3 ML-KEM（FIPS 203）+ X25519MLKEM768 混合（完成 2026-09-13）

core 内自研 FIPS 202（Keccak 海绵）与 FIPS 203 ML-KEM-768（零新
依赖）；适配层 X25519MLKEM768 混合组（0x11EC：share = ek(1184)‖
X25519 pk(32)，ss = ML-KEM‖X25519 共 64 B，服务端封装 + §7.2 封装
密钥检查）。出口全绿：FIPS 202/203 官方示例 + NIST ACVP 向量（含
modified-ciphertext 隐式拒绝）、ct 纪律（decaps ct-select）、自检
KAT、interop 混合握手、fuzz 目标 `mlkem-decaps`。

结果：mlkem768 keygen 54 µs / encaps 53 µs / decaps 76 µs；混合握手
1.22 ms，仅比纯 X25519（1.09 ms）+12%。实现期三处缺陷（encrypt 的
e₁ 域混用、§7.2 往返式模校验恒真、KAT 跨案例拼向量）全部由 ACVP
向量/自检拦截，注记见 AGENTS.md §9。

批准状态注记：ML-KEM 是 NIST 批准算法，但 CMVP 认证前 rustls 各
`fips()` 钩子仍恒返回 `false`（AGENTS.md 规则 3 不变）。

### M8.4 ML-KEM-512/1024 + 纯 ML-KEM 组（0x0200–0x0202，完成 2026-09-15）

`mlkem` 泛化为 FIPS 203 三参数集，差异收敛到单一 `fips203_params`
参数表——**差异不止 k**：ML-KEM-512 的 η₁ = 3、ML-KEM-1024 的
(du, dv) = (11, 5)，两处都曾按“三集同参”写错，由重生成的新代 NIST
ACVP 向量逐字节拦截（独立 python 参照仲裁定位）。引擎 k 为运行时
参数（K_MAX = 4，零堆分配），公开类型用裸 const 长度参数（不依赖
generic_const_exprs）；768 既有 API 不变。适配层纯 ML-KEM 三组进
默认与批准清单（服务端 `start_and_complete` 覆写 + §7.2 检查）。

结果：mlkem512 31/34/50 µs、mlkem768 51/54/75 µs（无回退）、
mlkem1024 77/78/106 µs；fips 矩阵自动扩为 3 套件 × 6 组。顺带修复
RUSTSEC-2026-0285（rustls 0.23.44 → 0.23.45）。

### M8.5 QUIC packet protection（RFC 9001，完成 2026-09-15）

三套件（AES-128/256-GCM、ChaCha20-Poly1305）实现 rustls
`quic::Algorithm`：PacketKey（nonce = IV ⊕ pn、先验后出）、
HeaderProtectionKey（AES-ECB / ChaCha20 单块掩码）、multipath
`for_path`；confidentiality/integrity limits 按 RFC 9001 §B.1。
CCM 恒 `quic: None`（RFC 9001 §5.1 以 AES-GCM 为强制基准，ring 同）。
core 唯一 additive 变更：`chacha20poly1305::chacha20_block` 公开化。

向量：RFC 9001 §A.2/A.3（完整 Initial 包，经公开 `quic::Suite::keys`
全链）+ §A.5（ChaCha 短头）逐字节；picoquic multipath 固定向量
**未采用**（rustls `KeyBuilder` 为 `pub(crate)`，第三方无法从 secret
重建 PacketKey），以 `Nonce::for_path` 同式 + 往返/非碰撞测试覆盖。
interop 内存 QUIC 回环：ferritls↔ferritls 三套件 + ferritls↔ring
双向交叉全绿（三级密钥切换、ALPN、transport parameters、
export_keying_material、1-RTT 密钥更新）。KeyChange 时序与逐包投递
的 harness 要点记录于 AGENTS.md §4 与实现级注记。

### M8.6 — TLS 1.2（完成，2026-11-21）

决策：套件面取**全 AEAD 10 套件**；`tls12` feature **默认开启**
（转发 `rustls/tls12`，`default-features = false` 可退出）。不做 CBC
（rustls `KeyBlockShape` 不支持非零 mac_key_length，且 SP 800-52r2
禁 CBC）、不做 DHE/RSA 密钥传输（rustls 仅 ECDHE）。

套件面（10）：

- GCM×4：`TLS_ECDHE_RSA/ECDSA_WITH_AES_128_GCM_SHA256`、
  `..._WITH_AES_256_GCM_SHA384`；
- ChaCha×2（仅默认模式）：
  `TLS_ECDHE_RSA/ECDSA_WITH_CHACHA20_POLY1305_SHA256`（RFC 7905）；
- CCM×4（仅 ECDSA，RFC 6655/7251）：
  `TLS_ECDHE_ECDSA_WITH_AES_128/256_CCM` 与 `..._CCM_8`；CCM_8 仅默认
  模式（8 字节标签不在 SP 800-52r2 面）。
- 批准模式 = GCM×4 + AES-128/256-CCM M=16（6 套件）。

复用事实（已核 rustls 0.23.46 源码）：

- PRF 经 `crypto::tls12::PrfUsingHmac` 包装现有 HMAC-SHA256/384 适配，
  不手写密钥调度；EMS（RFC 7627）、重协商、key block 派生、会话恢复
  均在 rustls 内部，provider 只供 PRF + AEAD。
- 记录层 helper `make_tls12_aad`、`Nonce::new`、`KeyBlockShape` 为公开
  API；`MAX_FRAGMENT_LEN` 是 rustls 内部常量，适配层按 RFC 5246
  §6.2.1 使用 16384。
- 签名适配已覆盖 TLS 1.2 全部方案（RSA-PSS/PKCS#1 × SHA-256/384/512、
  ECDSA P-256/384、Ed25519）；webpki 验证表已含 RSA PKCS#1
  SHA-256/384/512——两者零改动。
- rustls 的 ring/aws-lc provider 均未装配 TLS 1.2 CCM（枚举
  0xc0ac–0xc0af 无实现）——CCM 无 rustls 参照实现。

工作分解：

1. **core（边界内）**：CCM 引擎经私有 trait 泛化到 AES-128/256，新增
   `Aes256CcmAny`（`Aes128CcmAny` 公开 API 不变）；NIST CCMVS AES-256
   向量入库 + 全 M 矩阵 + 自检 KAT。AES-128 既有向量一行不改全绿 =
   回归 oracle。
2. **适配层**：新 `tls12.rs`（`#[cfg(feature = "tls12")]`）——TLS 1.2
   AEAD（GCM/CCM：4B salt + 8B explicit nonce、`make_tls12_aad`、保留
   记录 typ/version；ChaCha：12B IV XOR seq）、`key_block_shape`、
   `extract_keys`（GCM/ChaCha 映射，CCM 恒 `Err`）、10 套件静态表与
   批准子集。
3. **前置修复（kx.rs）**：X25519MLKEM768 与纯 ML-KEM 三组补
   `usable_for_version`（仅 TLS 1.3）——rustls 默认实现为全版本可用，
   不补会把 PQ 组放进 TLS 1.2 的 supported_groups。
4. **workspace/interop**：`tls12` feature 按 `["rustls/tls12"]` 转发；
   interop 默认启用；标量腿改
   `--no-default-features --features tls12` 保留覆盖（同步
   `tools/bench_matrix.py` 与 CI `test-scalar`）。

测试与出口条件：

- core：CCMVS AES-256 逐字节核对 + AES-128 全量回归绿。
- 适配层：PRF KAT（IETF TLS 邮件列表向量，同 rustls testdata
  `prf-result.1/3`）；GCM/ChaCha 记录字节对 ring 差分（同 key/iv/seq
  → 同记录）；PQ 组 TLS 1.2 门负例。
- interop：TLS 1.2 矩阵 ferritls↔ferritls 全 10 套件、ferritls↔ring
  GCM/ChaCha；CCM 以 OpenSSL 互操作仲裁（linux-gated）+ core 层
  CCMVS 兜底；mTLS、会话恢复、key log、损坏/截断记录失败路径各加
  TLS 1.2 腿；`negotiation.rs` 的 TLS1.2-only 拒绝测试翻转为成功。
- 命令：`cargo test --workspace`（默认 simd+tls12）、
  `cargo test -p ferritls-core --no-default-features`、
  `cargo test -p ferritls-interop --no-default-features --features tls12`、
  `cargo test -p ferritls-core --features fips`、
  `FERRITLS_TEST_NI=1 cargo test -p ferritls-rustls -p ferritls-interop`、
  clippy/fmt/deny。
- 文档同步：AGENTS.md（§4 TLS 1.2 事实/陷阱、§6 布局、§9 注记）、
  ARCHITECTURE 映射、lib.rs 能力表、VECTOR-PROVENANCE（CCMVS AES-256
  + PRF 向量）、FIPS.md（TLS 1.2 批准面）、README。

**完成记录（2026-11-21）**：core 的 AES-256-CCM 引擎 + CCMVS/自检
KAT（21 项）；适配层 10 套件与 PRF、记录层、key block、extract_keys；
interop 覆盖 10 套件自互操作、ring GCM/ChaCha 交叉、OpenSSL 全部
10 套件双向仲裁、mTLS、session-ID 与 ticket 恢复、TLS 1.2 KeyLog/
secret 提取、失败与记录边界（含零长度明文与多分片）、webpki 四条
真实链、fips 协商面、Ni 显式 A/B。OpenSSL 仲裁发现并修复
AES-256-CCM/CCM_8 误用 SHA-384 PRF 的缺陷（RFC 6655 §3 固定
HMAC-SHA-256）；批准模式复核发现 TLS 1.2 ECDSA 套件复用了含 Ed25519
的默认 `sign` 清单（fips provider 会签发 EdDSA ServerKeyExchange），
已改为批准专用静态实例并由负例守护。标量腿、MSRV 与 bench 矩阵已
接入 `tls12`。验证：默认/all-features、core 标量、tls12 标量、
core/rustls fips、Ni 全量腿、clippy 四配置、fmt、rustdoc、cargo deny
与 MSRV 1.88 检查均绿（2026-11-21）。

### P3 — TLS 1.2 性能轮（完成，2026-11-22）

M8.6 套件面落地后的首轮 TLS 1.2 性能测量与优化（feat/tls1_2 分支）。
动机：新套件面无性能覆盖；基线测得 CCM 软件仅 15 MiB/s（GCM 的
1/4.6），且 Ni 后端只覆盖 GCM/SHA-256——TLS 1.2 十套件中 CCM×4 +
ChaCha×2 共六个吃不到硬件。

交付（逐项 A/B 数字见 docs/BENCHMARKS.md §5.8）：

1. **基准覆盖**：`tls12`/`tls12_ni` 基准（记录层 6 代表套件 ×
   1350 B/16 KiB × seal/open + 全握手含 ring 基线，软件/Ni 双腿）。
   握手基准双侧禁用会话恢复（TLS 1.2 session ID 在 ServerHello 内
   交付，默认缓存会把迭代测成恢复握手）；每案例断言协商结果 +
   setup ping-pong。
2. **就地 AEAD API + 记录层重写**：core GCM/CCM/ChaCha 增
   `seal_in_place`/`open_in_place`（Vec API 降为包装，公开 API 纯
   增量）；TLS 1.3/1.2/QUIC 记录层全走就地，EIV 解密经
   `into_plain_message_range` 零回拷。Ni 记录层 −5…−12%，软件
   −0.2…−3.9%，Vec API/握手中性；每记录分配 seal 2→1、open 1→0。
3. **CCM AES-NI 后端**：`ops::AeadCcmOps` 独立注册表（CCM 不需
   CLMUL）；kernel = CBC-MAC 串行 AESENC 链 + CTR 4 块交错；安装
   KAT（core 自检同源固定答案 + RFC 3610 PV#1）+ GCM/CCM 各 2000 组
   软/Ni 差分。TLS 1.2 CCM×4 与 TLS 1.3 CCM×2 安装后走硬件：
   记录层 56–69×（15 → ~840–920 MiB/s），同会话软/Ni 对照
   CCM-128 65–69×、CCM-256 74–78×。

门：全向量套件 simd/标量/fips/Ni 四腿一行不改全绿 + clippy
`--all-targets -D warnings` + fmt；常数时间形态不变（标签比较仍在
core，后端只算不比；失败 open 零化）。

余留候选（未排期）：ChaCha AVX2/AVX-512 后端、Ni GCM CTR 交错、
ECDH/ECDSA 硬件加速（握手对 ring ~8.5× 差距的主因）——见
BENCHMARKS §5.8.3。

## M9 — 国密（RFC 8998，计划与事实见 docs/SM.md）

决策（2026-11-27）：范围 = RFC 8998 TLS 1.3 商密套件（不做 TLCP/
GM/T 0024——rustls CryptoProvider 模型无法表达）；代码在 core 内
经 `sm` feature 门控（**默认关闭**，FIPS 送审产物不含国密代码）；
SM2/SM3/SM4 全部非批准（同 ChaCha20/Ed25519 口径）。仲裁分工：
原语/证书层 = 自编译 OpenSSL 3.5.5（`distid` 参数、`-config` 绕过，
见 SM.md §5.1）；握手层 = Tongsuo（M9.4 前编译）。

### M9.1 — SM3 + HMAC-SM3 + HKDF-SM3（出口条件，动手前钉死）

1. core：`sm3.rs`（GB/T 32905-2016，照 `sha2.rs` 形态：流式 +
   one_shot + Drop 零化）；`HmacSm3`/`extract_sm3`/`expand_sm3`
   经现有宏实例化；全部 `#[cfg(feature = "sm")]`。
2. 向量：GB/T 32905 官方两组（"abc"、"abcd"×16）+ 空串逐字节核对；
   填充边界/长消息/百万字节 'a'/SHAVS 风格蒙特卡洛（滚动三摘要链，
   无官方 SM3 MCT——结构同 SHAVS §4.3，迭代规模自定并记录）由
   **独立 Python 参照**（tools/gen_sm3_vectors.py）生成，全部经
   自编译 OpenSSL 交叉核对；HMAC-SM3（RFC 4231 输入形态 + 131 B
   超块长密钥）与 HKDF-SM3（RFC 5869 TC1–3 形态）同链生成，
   OpenSSL `dgst -mac hmac` / `kdf HKDF` 交叉。落盘
   `tests/vectors/sm/sm3_vectors.json` + `tests/sm3.rs`。
3. 门：`cargo test -p ferritls-core --features sm` 与
   `--no-default-features --features sm` 双配置绿；默认/fips 构建
   （sm 关）零影响（既有测试一行不改）；clippy（含 sm）/fmt 绿。
4. 文档同步：SM.md（新建）、ROADMAP、AGENTS（§6 布局/命令、§9
   注记）、ARCHITECTURE（L1 层）、FIPS §6.6（非批准行）、lib.rs
   模块表、VECTOR-PROVENANCE（sm3 行 + 再核对指引）。
5. CI：新增 `test-sm` job（medium，core sm 双腿 + sm clippy）；
   既有各腿零改动（`--all-features` 自动含 sm）。

**完成记录（2026-11-27）**：`sm3.rs`（流式 + one_shot + Drop 零化，
异或链值更新）+ `HmacSm3`/`extract_sm3`/`expand_sm3` 宏实例化，全部
`sm` 门控；`tests/sm3.rs` 12 测试——官方 A.1/A.2 KAT 与 gmbz.org.cn
PDF 原文逐字节核对，派生向量（14 填充边界 + 6 长消息 + 百万 'a' +
100 检查点 MCT + 9 HMAC + 3 HKDF）经独立 Python 参照生成并全量
OpenSSL 交叉（tools/gen_sm3_vectors.py）。验证：sm simd/标量双腿、
默认 workspace、all-features（sm+fips）、core/rustls fips、clippy
三配置（默认/sm/all-features）、fmt、MSRV 1.88（sm 标量 check）均绿；
既有测试一行未改。CI 新增 test-sm job + msrv sm check 腿。

### M9.2 — SM4 + SM4-GCM/CCM（出口条件，动手前钉死）

1. core：`sm4.rs`（GB/T 32907-2016，32 轮；**掩码扫描 S-box**，
   禁秘密索引查表，AES 同款 ct 纪律；轮密钥 Drop 零化）；
   `encrypt_ctr_batch` 语义与 AES 同构（低 32 位 BE 递增）。
2. **GCM 引擎泛化**（`CcmAes` 先例）：私有 `GcmCipher` trait +
   泛型 `GcmCore<C>`（GHASH/CTR/tag 逻辑单一来源），AES 软核改为
   委托；`Sm4Gcm` 公开类型软件直通（**不预写 ops trait**）。
   SM4-CCM：`impl CcmAes for Sm4` + `Sm4Ccm` 固定 TLS 形态
   （M=16、nonce 12、L=3，同 `Aes128CcmTls`）。公开类型均提供
   Vec + 就地双 API（P3 形态），先验后出、失败零化。
3. 向量：GB/T 32907 附录 A 官方示例（单块 + **10⁶ 次迭代**）与
   gmbz.org.cn 原文逐字节核对；RFC 8998 附录 A.1/A.2（SM4-GCM/CCM）
   逐字节核对；派生向量（ECB 随机块 OpenSSL 交叉 + AEAD 边界形态）
   由独立 Python 参照生成，参照先对官方向量锚定
   （tools/gen_sm4_vectors.py，同 ccm.rs M=16 链路）。
4. 硬门：**既有 AES-GCM/CCM 全部官方向量与测试断言一行不改全绿**
   （回归 oracle；内部单元测试的构造脚手架可随引擎重构调整）+
   新向量绿 + ct 声明 + **基准前后对比**（criterion aead
   `--save-baseline`/`--baseline`，GCM 泛化不得引入 AES 路径回归）。
5. 双配置（sm simd/标量）+ 默认/fips 零影响 + clippy/fmt/rustdoc 绿。
6. 文档同步：SM.md、ROADMAP、AGENTS §9 注记（sm4.rs + GcmCore）、
   ARCHITECTURE、FIPS §6.6、lib.rs 模块表、VECTOR-PROVENANCE。

**完成记录（2026-11-27）**：`sm4.rs`（掩码扫描 τ、CK 编译期生成、
输出反序、轮密钥零化）；`GcmCore<C: GcmCipher>` 泛型引擎（AES 软核
委托，`Sm4Gcm` 软件直通）；`impl CcmAes for Sm4` + `Sm4Ccm`（M=16/
nonce 12/L=3 固定形态）。向量：GB/T 32907 A.1/A.2 与官方 PDF 逐字节
核对（含全部 32 轮密钥锚）；RFC 8998 A.1/A.2 逐字节核对；派生
ECB 64 块 OpenSSL 交叉 + AEAD 40 组参照锚定生成
（tools/gen_sm4_vectors.py）。验证：sm simd/标量双腿、既有 AES-GCM/
CCM 向量与断言零改动全绿、criterion aead `pre-m92` 基线对比 16 项
全部 −1.8%…−0.3%（噪声带，无回归）、clippy 三配置/fmt/rustdoc
双配置（-D warnings）、MSRV 1.88（sm 标量）均绿。

### M9.3 — SM2 曲线/ECDH/签名/密钥装载（出口条件，动手前钉死）

**侧信道设计说明（先写，SM.md 风险登记；P-256 先例）**：

- **标量乘**：复用 `sw_curve!` 的 (R0, R1=R0+Q) 不变式阶梯 +
  标量盲化 d′ = d + r·n（r 为 OS 熵 64 位随机整数，整数加法不取模）
  ——位选择/点选择全掩码，无秘密条件分支/访存。SM2 的 a = −3 mod p
  （RFC 8998 §3.2.1 与 GB/T 32918.5 双重核对），宏的 a=−3 公式直接
  适用；cofactor h=1，无小阶子群面（无穷远结果检查保留）。
  **等点加法完备化（出口条件 5）**：madd 的 h=0∧r=0 退化显式返回
  预计算 2Q——小标量（测试/k=1 边界）不再依赖"概率不可达"论证。
- **随机 k（GB/T 32918.2 要求随机，不套 RFC 6979）**：64 字节 OS 熵
  → mod n 按位归约（`from_bytes_be_mod`，ct；偏置 ≤ 2⁻²⁵⁶，同
  `SecretKey::generate` 先例），k=0 重抽；上限 8 次 → `EntropyFailed`。
  签名重试条件 r=0 / r+k=n / s=0 为秘密条件分支，概率各 ~2⁻²⁵⁶——
  与 ECDSA `sign` 的零检查同先例（sign.rs 已有实践），实际不可观测。
- **标量域算术**（r = e+x₁、s = (1+d)⁻¹(k−r·d)、Fermat 逆）：全部
  ct Montgomery 乘/加/减 + 固定指数掩码模幂，无秘密控制流。
- **验证路径**：全公开数据（r/s/t/u 坐标），可变时间无妨；
  `mul_point_pub` 入口 k mod n 规范化（AGENTS §9 既有注记）。
- **零化**：d（Drop）、k 字节与盲化标量 Vec（显式）、熵种子（构造后）；
  标量域 Copy 临时值同 ECDSA 先例（栈上，不单独 Drop）。
- **ZA/e**：输入全公开（ID/消息/公钥），常规 SM3 流式。

**出口条件**：

1. core（全部 `#[cfg(feature = "sm")]` 门控密码学实现）：
   - `fields.rs`：`FpSm2`/`FpSm2Scalar`（`fp_field!` 4 limb，参数
     编译期推导 R/R²/N0，不手抄）；
   - `ecdh.rs`：`sw_curve!` 增加批准状态参数（P-256/384 传 Approved
     行为不变），`sm2` 实例 NonApproved——ECDHE = 普通 ECDH（RFC 8998
     §3.4，**不是** GB/T 32918.3 密钥交换协议），共享秘密取 x 坐标；
   - `sign.rs`：`sm2` 模块——`SigningKey`（d ∈ [1, n−2] 装载校验，
     d=n−1 使 1+d 不可逆）、`sign(id, message)` 显式 ID 参数（双 ID
     语义由调用方选择，SM.md §3）、随机 k、DER SEQUENCE{r,s}；
     `VerifyKey::from_sec1_point` + `verify(id, message, sig)`
     （t=(r+s) mod n ≠ 0、R=(e+x₁) mod n 比对）；测试/向量专用
     `sign_with_k_for_test`（doc(hidden)，生产禁用）；
   - `der.rs`：SM2 曲线 OID（1.2.156.10197.1.301）识别 +
     `ParsedPrivateKey::Sm2`。**门控例外（记录于 SM.md）**：OID 常量/
     枚举变体/解析分派**不** sm 门控——纯 DER 分派无密码学，保证
     ferritls-rustls 穷举 match 在任意 feature 组合下编译（core/sm
     开而 rustls/sm 关的 unification 边角）；SM2 密码学实现全部 sm
     门控不变。适配层 KeyLoader 的 Sm2 臂 M9.3 返回显式错误
     （RFC 8998 装配属 M9.4），ferritls-rustls 增加 `sm` 转发 feature。
2. 向量（AGENTS 规则 7 链路，同 SM4-AEAD 先例）：
   - **官方锚**：GB/T 32918.2-2016 附录 A.2 示例 1（**示例曲线**，
     RFC 8998 §3.2.1 明确允许用于测试用例）——独立 Python 参照
     （tools/gen_sm2_vectors.py，通用曲线参数）逐字节复现全部中间值
     （ZA/e/k·G/r/(1+d)⁻¹/s/t/s·G/t·P/R），与 gmbz.org.cn 官方 PDF
     核对；curveSM2 参数与 RFC 8998 §3.2.1 + GB/T 32918.5 双重核对；
   - **派生向量**（参照锚定后生成，落盘 tests/vectors/sm/sm2_vectors.json）：
     curveSM2 的 k·G 锚、ECDH 共享秘密、固定 (d,k) 确定性签名
     （双 ID：`1234567812345678` / `TLSv1.3+GM+Cipher+Suite`，含空
     消息/空 ID/长 ID 形态）；
   - **OpenSSL 交叉**（自编译 3.5.5，生成期）：ECDH 经
     `pkeyutl -derive`；签名经 `pkeyutl -sign/-verify -rawin -digest
     sm3 -pkeyopt distid:<ID>` 双向（参照签名 OpenSSL 验、OpenSSL
     签名参照验）；PKCS#8 装载样本经 `ecparam -name SM2 -genkey` 生成。
     **实施中实测**：该构建 SM2 密钥类型不支持普通 ECDH derive，
     ECDH 仲裁改由第三方 `ecdsa` 库承担（完成记录为准）。
3. 对抗性测试（Wycheproof 不覆盖 SM，自建）：离曲线/非法编码公钥、
   r/s 零/超阶/负数/非最短 DER/尾随字节、错误 ID、篡改消息、
   d=0/n−1 装载拒绝、PKCS#8 畸形矩阵——全部 Err 不 panic。
4. 门：sm simd/标量双腿绿；**默认/fips 构建零影响（既有测试一行不改）**；
   `sw_curve!` 参数化不改变 P-256/384 行为（既有 ECDH/ECDSA 向量即
   回归 oracle）；clippy 三配置/fmt/rustdoc 双配置（-D warnings）/
   MSRV 1.88（sm 标量）绿。
5. **实施中发现的既有缺陷（2026-11-30，SM2 小标量锚测试暴露）**：
   `sw_curve!` 盲化阶梯的 madd 在 h=0∧r=0（等点相加）时误返无穷远。
   均匀随机标量触发概率 ~2⁻²⁵⁶（旧注记据此认为不可达），但**小标量
   高频**：d′ = r·n + d 的二进制前缀在 r 为奇数时 ≡ (n+1)/2 mod n
   （d=2 时失败率 ~50%，P-256/SM2 探针实测同构）。修复：`add_or_copy`
   预计算 2Q（雅可比倍点，无模逆），h=0∧r=0 掩码选择返回 2Q——
   对全部标量诚实。该修复触碰 P-256/384 热路径：**基准前后对比**
   （criterion ecdh/sign `pre-sm2fix` 基线）+ 既有全部向量一行不改
   全绿为硬门；AGENTS §9 旧注记同步修订。
6. 文档同步：SM.md（状态+门控例外）、ROADMAP、AGENTS §9 注记、
   ARCHITECTURE、lib.rs 模块表、VECTOR-PROVENANCE（sm2 行+再核对
   指引）、README 中英。

**完成记录（2026-11-30）**：`FpSm2`/`FpSm2Scalar`（fp_field! 编译期
推导 + 常数锚 + 双 oracle）；`sw_curve!` 批准状态参数化 + `ecdh::sm2`
（NonApproved）；`sign::sm2`（ZA 参数由域常数派生、随机 k = 64B OS 熵
mod n、d ∈ [1, n−2] 装载校验、双 ID 常量、sign_with_k_for_test 测试入口）；
`der.rs` SM2 PKCS#8 分派（门控例外见 SM.md）+ ferritls-rustls `sm`
转发 feature + KeyLoader Sm2 臂（M9.4 替换）。**等点完备化修复**：
add_or_copy 显式返回预计算 2Q（小标量盲化路径旧缺陷，d=2 失败率
~50%）+ p256/sm2 小标量回归测试（每标量 20 次独立盲化抽样）。
向量：GB/T 32918.2-2016 附录 A.2 示例 1 全中间值经独立 Python 参照
逐字节锚定（官方 PDF 2026-11-30 下载核对）；curveSM2 参数 RFC 8998 +
GB/T 32918.5 双重核对（内联守护）；派生 k·G 8 组 + ECDH 3 对 +
确定性签名 8 组（tools/gen_sm2_vectors.py），点运算/ECDH 经第三方
ecdsa 库交叉、签名经 OpenSSL 双向交叉 7/8（空 ID 仅参照链）。
验证：tests/sm2.rs 13 测试 + core sm lib 76 测试绿；sm simd/标量、
workspace 默认/all-features、core/rustls fips 全绿（既有测试一行
未改）；clippy 三配置/fmt/rustdoc 双配置（-D warnings）/MSRV 1.88
（sm 标量）绿；criterion ecdh/sign `pre-sm2fix` 基线对比 16 项全部
−1.44%…+0.18%（噪声带，等点修复无性能回归）。

### M9.4 — RFC 8998 适配层集成 + Tongsuo 握手仲裁（出口条件，动手前钉死）

**已核实的 rustls 0.23.46 补充事实（本地源码逐行，修订 SM.md §2）**：

- `SignatureScheme::algorithm()` 对 `Unknown(0x0708)` 返回 **None**
  （match 只认命名变体，`_ => None`）——SM.md 旧记"签名字节 8 →
  ED448"有误。影响面：客户端 `schemes.retain(algorithm().is_some())`
  仅在 provider 无 TLS 1.3 套件时触发（我们提供，无影响）；
  `verify_tls12_signature` 拒绝 algorithm()=None 的 scheme，但 SM2
  仅 TLS 1.3——`verify_tls13_signature` 只查 `supported_in_tls13`
  （0x0708 通过）✓。
- `NamedGroup::Unknown(0x0029).key_exchange_algorithm()` = ECDHE
  （0x29 不在 0x100..0x200 DHE 区间）✓。
- TLS 1.3 `usable_for_signature_algorithm` 恒 true；
  `SigningKey::algorithm()` 返回 `SignatureAlgorithm::Unknown(8)`
  使 TLS 1.2 套件过滤（`scheme.algorithm() == Some(sig_alg)`）自然
  拒绝 SM2 密钥 ✓。
- `Tls13CipherSuite::can_resume_from` 比较 `hash.algorithm()`：
  SM3 = `HashAlgorithm::Unknown(7)` 两套件一致；但这只是**客户端
  哈希兼容性**。rustls 0.23.46 服务端 `server/hs.rs::can_resume`
  还要求 `resumedata.cipher_suite == suite.suite()`（精确套件），
  因此 GCM ticket → CCM 服务器实际退回 **Full**，不是 Resumed。
  同套件恢复正常；跨套件恢复的旧说法已修正（M9.4 后续审查）。
  HRR 转录哈希一致性同式 ✓。
- 客户端 signature_algorithms 来自 `mapping` 键表——SCHEME_MAP 加
  `Unknown(0x0708)` 项即自动 offer ✓。

**出口条件**：

1. 适配层（ferritls-rustls，全部 `#[cfg(feature = "sm")]`；装配双门控
   `cfg(all(sm, not(fips)))` + FIPS 独立清单）：
   - cipher.rs：`Sm3Hash`（Unknown(7)）+ `HmacSm3Impl` +
     `HkdfUsingHmac`；`Sm4GcmAead`/`Sm4CcmAead`（key_len 16、
     **extract_keys 恒 Err**——ConnectionTrafficSecrets 无 SM4 变体、
     **quic: None**——RFC 8998 DTLS-OK=No）；套件静态
     `Unknown(0x00C6)`/`Unknown(0x00C7)`；confidentiality_limit 取
     AES-GCM/CCM 同值（1<<24 / 1<<23；SM4 同 128-bit 块形态，
     draft-irtf-aead-limits 无 SM4 条目，保守同界并记录）；
   - kx.rs：`CurveSm2`（Unknown(0x0029)，`usable_for_version` 仅
     TLS 1.3——RFC 8998 §3.1 MUST NOT 旧版本）；
   - verify.rs：`Sm2SigSm3` 验证算法（按消息形态分派证书默认 ID /
     握手 ID，alg id 字节按 SM.md §4 实测）+ sm 扩展清单；
   - sign.rs：`Sm2Key`/`Sm2Signer`（**ID_TLS13**，scheme
     Unknown(0x0708)）；KeyLoader Sm2 臂：cfg(all(sm,not(fips)))
     真实装配，其余组合显式错误；严格 profile 的 SM2-only key
     provider（`Sm2KeyLoader`）；
   - provider.rs：default_provider 追加 SM 套件（偏好序末尾）+
     混合 sm 面；另提供严格 `sm_provider()`（两 SM 套件 +
     curveSM2 + SM2-only 验证集/密钥装载）；fips_mode_provider
     永不 SM。
2. **Tongsuo 握手仲裁**：8.4.0 源码静态构建（no-shared）；CLI
   `s_server`/`s_client` 子进程仲裁（openssl crate 链接系统库无法
   指向 Tongsuo）；linux + sm + `FERRITLS_TONGSUO` 门控（缺二进制
   显式跳过）；**两套件 × 双向**（ferritls 客户端 ↔ Tongsuo 服务端、
   Tongsuo 客户端 ↔ ferritls 服务端），SM2 证书链 + curveSM2。
   CI 不含 Tongsuo 腿（构建预算超 medium 档）——覆盖缺口显式记录
   （SM.md 风险登记退路）。
3. SM2 证书链：自编译 OpenSSL 生成 root→leaf（SM2-with-SM3，默认
   ID 签发），落 interop tests/certs/ + README 再生成命令；webpki
   真实链校验经 ferritls 验证算法。
4. 测试：rustls api.rs sm 清单断言 + 单元测试（SM3/HMAC-SM3 KAT、
   extract_keys Err、SM 记录往返）；interop `tests/sm.rs` 自互操作
   矩阵（两套件 × 双向 + SM2 链校验 + keylog + fips 拒绝 + TLS 1.2
   拒绝）+ `tests/tongsuo.rs` 仲裁；interop 增加 `sm` 转发 feature。
5. 门：sm simd/标量双腿绿；**默认/fips 构建零影响（既有测试一行
   不改）**；clippy 三配置/fmt/rustdoc 双配置/MSRV 1.88 绿；纯新增
   无热路径重构，免基准门。
6. CI：test-sm 保持 core-only；新增 `test-sm-interop` job（medium，
   rustls + interop 的 sm 腿）与 `test-sm-scalar`（外加上两者的
   `--no-default-features` sm 标量腿）。
7. 文档同步：SM.md（状态+事实修订+Tongsuo 构建记录）、ROADMAP、
   AGENTS（§4 事实/§6 布局/§9 注记）、ARCHITECTURE、lib.rs 模块表、
   README 中英、VECTOR-PROVENANCE（证书来源）。

**完成记录（2026-12-01）**：`ferritls-rustls/src/sm.rs`（Sm3Hash/
HmacSm3Impl/HkdfUsingHmac、Sm4GcmAead/Sm4CcmAead、两套件静态
Unknown(0x00C6/0x00C7)、CurveSm2 组、Sm2SigSm3 消息形态 ID 分派、
Sm2Key/Sm2Signer 握手 ID、SM 扩展清单）；provider 双门控装配
（`cfg(all(sm, not(fips)))`）与严格 `sm_provider()`；KeyLoader Sm2
臂真实装配 + SM2-only `Sm2KeyLoader`；interop `sm`/`fips` 转发
feature。**实施中发现并记录**：rustls 链校验与 CertificateVerify
共用验证算法 → 早期按双 ID 依次尝试，后续审查改为按消息形态精确
分派（证书 TBS 0x30 vs CertificateVerify 64×0x20；SM.md §3）；
自编译 OpenSSL SM2 默认空 ID → 证书链显式 `-sigopt distid`
重生成（certs/README.md）；`SignatureScheme::algorithm()` 对
Unknown 返回 None（SM.md §2 旧记修订）。Tongsuo 8.4.0 源码构建
（gh-proxy 镜像）+ tongsuo.rs 双向仲裁 **8/8 稳定**（两套件 ×
双向；stderr 先 kill 再读、-naccept 坑、SERIAL 锁三处实测修复；
后续加 `-verify_return_error`/hostname 校验与握手 deadline）。
测试：rustls sm lib + api 绿；interop sm 测试 + tongsuo 2 测试绿；
sm simd/标量（core/rustls/interop）、workspace 默认/all-features
（sm+fips 门控空编译）、core/rustls fips 全绿（既有测试除 sm 感知
计数断言外零改动）；clippy 三配置/fmt/rustdoc 双配置（-D warnings）
/MSRV 1.88 绿。CI：新增 test-sm-interop / test-sm-scalar job
（medium），publish needs 补 test-sm/test-sm-interop/
test-sm-scalar；Tongsuo 腿不在 CI（预算，覆盖缺口显式记录）。
跨套件恢复实测为 Full（rustls 服务端要求精确套件），同套件恢复
保持 Resumed；测试已锁定。

**后续加固（2026-12-02，M9 完成后的测试补强）**：新增
`crates/ferritls-core/tests/sm_differential.rs`——以 RustCrypto
`sm3` 0.5 / `sm4` 0.6 / `sm2` 0.14 与 `gmcrypto-core` 1.21 为独立
代码基做原语差分（13 测试）：SM3 全长度/流式分块、HMAC/HKDF-SM3、
SM4 单块双向、SM4-GCM/CCM 随机参数矩阵、SM2 公钥/ECDH/签名双 ID/
任意字节 ID/标量边界/公钥解析接受面/无穷远点伪造拒绝。固定锚取自
RustCrypto 的 OpenSSL SM2 向量与 gmcrypto-core 的 gmssl/OpenSSL
GCM/CCM KAT；参照 crate 仅列 dev-dependencies（不进发布依赖或
FIPS 边界），来源记录见 VECTOR-PROVENANCE。simd/标量双腿、clippy/
fmt 绿；官方 KAT 仍为最终仲裁。

**feature 更名（2026-12-02，发布前收口）**：`gm` → `sm`，与 RFC 8998
的 ShangMi 术语及 SM2/SM3/SM4 算法族对齐（决策与保护词清单见
docs/SM.md §1）。`gm` 名从未发布（crates.io 停在 0.6.0），零 semver
影响。范围：三 crate + fuzz 的 feature、`sm_provider()` 等公开 API、
`ferritls_rustls::sm` 模块、全部 cfg 门控、CI job（test-sm /
test-sm-interop / test-sm-scalar）、测试文件（interop tests/sm.rs、
core tests/sm_differential.rs、tests/vectors/sm/）与文档
（docs/GM.md → docs/SM.md）。协议固定串（握手 ID
`TLSv1.3+GM+Cipher+Suite`）、GM/T 标准号、gmssl/gmcrypto-core 等
第三方名与中文"国密"措辞不改。全门禁重跑绿。

**SM 性能轮（2026-12-02，标量 + portable simd，数字与 A/B 表见
BENCHMARKS §5.9）**：① SM2 签名公钥点懒缓存（`OnceLock`，公开数据；
签名稳态只剩 k·G 一次盲化标量乘）——sm2-sign 1.213 ms → 612 µs
（−49.5%）；② SM3 消息扩展融合进主循环（sha2 软流水同款，双 oracle
`fused_compress_matches_two_phase_reference` 守护）——SM3 系 −6~9%；
③ SM4 SIMD 字节并行 CTR 批（`ctr_simd`：`Simd<u8, L>` 字节平面，
L=32/16 编译期两档（AVX-512 亦 32，L=64 表占满 L1 实测回归）；τ 保持 256 项掩码全扫描，公开常量预 splat
向量表 + 4 独立累加器；余块标量）+ `encrypt_block` 强制内联（独立
符号 τ 降为 cmp/cmov 慢 5× 的内联漂移修复）——默认档 GCM −24~28%、
CCM −14~16%；AVX2 同 ISA 对照 GCM 16 KiB −37.6%。

**常数时间声明**：三项优化均不引入秘密条件分支/访存——公钥缓存
存公开值、访问分支只依赖"是否已缓存"（公开状态）；SM3 融合调度的
轮索引公开；SM4 SIMD 批的 τ 仍是全 256 项掩码扫描（无秘密索引），
向量表内容为公开 S-box/索引常量、下标为公开循环计数（AGENTS §5.1
允许类），通道宽度按编译期目标特性、批分发只依赖公开 n。标量路径
原样保留为永久回退与 oracle 基线。

**验证**：SM 全部向量/差分/双 oracle 一行不改且绿（simd + 标量双
配置）；workspace 默认/all-features、rustls/interop sm 各腿、
Tongsuo 仲裁、clippy 四腿、rustdoc、MSRV 1.88 全绿。基准适配：
core hash/aead/sign/ecdh 增 SM 案例（`--features sm`）、perf example
增 SM 腿、openssl_matrix 增 matrix-sm 家族（sm3-stream /
sm4-ecb-16384；SM4-GCM/CCM、SM2 签名/ECDH 因 openssl 绑定缺席不
入矩阵，原因记录于 BENCHMARKS §8.5）、bench_matrix.py 两腿加 sm。

## 已知问题

- windows-gnu 工具链构建带 cc 依赖的 dev-deps 需要 ucrt64 在 PATH
  最前（静默崩溃；AGENTS.md §6.3，CI 不受影响）。
