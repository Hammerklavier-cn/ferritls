# FIPS 140-3 路线：边界定义、工程要求与认证三阶段

> **当前状态声明（必须保留在任何派生宣传中）**：ferritls **尚未**通过
> CMVP 认证，`fips` feature 表示“按 FIPS 批准模式运行”，不是认证声明。
> 截至 2026-09，**没有任何纯 Rust 密码模块通过 CMVP 认证**（最近先例
> 是 Go 标准库模块：CAVP 证书 A6650，2025-05 进入 Modules-In-Process）。

## 1. 模块边界

**边界 = `ferritls-core` crate 的一个锁定版本快照（编译产物）。**

- 边界内：全部密码学算法实现、DRBG、自检、DER 密钥解析（申报为支撑
  功能）、常数时间工具。
- 边界外：rustls、适配层、测试、互操作 crate，以及硬件后端 crate
  （`ferritls-backend-x86_64`：不安装即不参与任何运算，白名单不适用，
  但该 crate 目标零第三方依赖；**发布它（crates.io 上架）不改变边界**，
  边界恒为 `ferritls-core` 快照）。
- 批准模式固定软件后端：`ops::install()` 在 `fips` feature 构建下直接
  拒绝；硬件后端是否纳入边界属阶段 C 决策，不是默认权利。
- 边界内依赖白名单（新增须更新本表并过 PR 评审）：

| 依赖 | 用途 | 审计/验证状态 |
|---|---|---|
| subtle | 常数时间原语 | Quarkslab 对 dalek 系审计（2021）覆盖 subtle |
| zeroize | 秘密零化 | 体量极小，社区广泛使用；无已知公告 |
| getrandom | OS 熵（边界外输入） | 广泛审计（rustls 自身依赖链） |

- `simd` 默认 feature 使用标准库 `core::simd`（portable_simd）：**属
  std，不是第三方依赖，白名单不变**；stable 工具链上经
  `RUSTC_BOOTSTRAP=1` 编译（仓内 `.cargo/config.toml [env]` / CI env /
  下游自带 env；`default-features = false` 整体退出回标量路径）。
  portable_simd 稳定后拆除该 env 依赖。
- 快照纪律：送审版本 `--locked` + 固定工具链构建（连同
  `RUSTC_BOOTSTRAP` 与 target-feature 组合一并记录，见 §6.1/§6.5）；
  发布产物与送审产物可复现比对。**边界内任何源码改动都会使证书失效**，
  需重验证或走 CMVP 更新流程（Go 先例：约每年重验证一次）。
- 0.10.0（rustls 0.24 线）在边界内新增只读
  `rsa::SigningKey::public_key_pkcs1_der()`：只编码公开的 `n/e`，
  不参与私钥运算、不接触 CRT 分量；它仍属于边界源码快照变更，随
  0.10.0 快照重验证。适配层用其生成 SPKI，避免把 DER 公钥编码
  复制到边界外。

## 2. 工程要求清单（阶段 A：已完成）

FIPS 140-3（ISO/IEC 19790）对软件模块的核心要求与对应物：

| 要求 | 对应物 | 里程碑 |
|---|---|---|
| 上电自检（KAT per 批准算法 + 完整性测试） | `selftest` 模块；失败进入错误状态拒绝服务 | M5 |
| 批准的 RBG（SP 800-90A） | `drbg`：AES-256-CTR CTR-DRBG，每次生成以 128 位 OS 熵重播种 | M5 |
| 批准算法-only 的服务模式 | `fips` feature + `fips_mode_provider()` 套件清单 | M7 |
| SSP 零化 | ZeroizeOnDrop 清单（ARCHITECTURE.md §6） | M5 审计 |
| 算法实现与 CAVP/ACVP 向量一致 | tests/vectors/ + ACVP demo CI runner | M1–M7 |
| 密钥建立按批准方法（SP 800-56A） | P-256/384 ECDH；X25519 排除出批准模式 | M3 |
| 安全策略文档（SP 800-140Br1 结构） | 本文件持续演进为送审底稿 | 持续 |

批准/非批准算法表见 `ferritls-core/src/policy.rs`（SP 800-52r2 口径）。

## 3. 认证三阶段

### 阶段 A：工程就绪（已完成，零外部成本）

边界、自检、DRBG、零化、门控、向量、文档。完成即“FIPS-ready”，
对下游的承诺止于“具备送审条件的工程形态”。

### 阶段 B：算法证书（CAVP/ACVP，需外部主体）

- 需要注册主体 + NVLAP 认可实验室（atsec / UL / Lightship / Acumen /
  Gossamer 等询价）。
- 流程：能力声明 → ACVP production 向量（仅实验室通道）→ 算法证书。
- 先用 ACVP demo server + 官方静态向量集在 CI 预演（M7 建成）。
- 费用量级：实验室服务数万至十几万美元（无 NIST 官方费用；以报价为准）。

### 阶段 C：模块验证（CMVP）

- SP 800-140Br1 安全策略 → 实验室测试（ISO/IEC 24759）→ 提交 →
  Modules-In-Process → 证书（预期 12–24+ 个月，参考 Go 模块进度）。
- 证书落地后：在**锁定的快照版本**上引入 `fips-validated` feature，
  翻转 rustls `fips()` 语义为 `FipsStatus::Certified`；其他版本仍为
  `FipsStatus::Unvalidated`（0.9/0.23 线的 bool `false` 在 0.10/0.24
  线对应 `Unvalidated`）。
- 目标安全等级：Level 1（软件库的现实选择；Go/AWS-LC/wolfCrypt 的
  软件模块均为 L1）。
- 纯 Rust/无汇编的真实收益：实验室源码审查范围内没有手写汇编需要
  注释证明——降低审查工作量，不降低要求。

## 4. 与 rustls 生态的 FIPS 现状对比

| 选项 | 状态 |
|---|---|
| rustls + aws-lc-rs `fips` feature | 当前唯一可用路径（AWS-LC-FIPS 证书 #4662/#5132 系列），C/汇编实现 |
| rustls + ring | 无 FIPS 声明 |
| rustls + rustls-rustcrypto | 明确声明非 FIPS |
| **rustls + ferritls** | 阶段 A（工程就绪）→ 目标阶段 C |

## 5. 风险登记

- **无先例风险**：首批纯 Rust 送审者会遇到实验室对 Rust 工具链/构建
  可复现性的额外盘问；对策：提前沟通工具链锁定方案，参考 Go 模块的
  安全策略文档结构。
- **周期错配**：认证与开发解耦（AGENTS.md §8）；provider 功能发布
  不等证书。
- **140-2 → 140-3 过渡期实验室产能紧张**（2026-09 起 140-2 模块转
  Historical）：询价排期要趁早。
- **算法面演进**：SP 800-227（混合密钥建立）落地后，X25519MLKEM768
  是 X25519 进入批准模式的通道（M8.3 已实现，待认证）。

## 6. 安全策略底稿（SP 800-140Br1 结构，阶段 B/C 送审文档骨架）

> 本节随实现演进持续补全；**证书落地前不对外构成任何合规声明**。

### 6.1 密码模块规格（SP 800-140C §1）

- 模块：`ferritls-core`，纯软件实现，版本 = 申报时锁定的源码快照
  （送审时以 tag 钉死）+ `--locked` 依赖 + 固定 Rust 工具链（含
  `RUSTC_BOOTSTRAP=1` 编译环境与 `simd` feature 档位）。
- 类型：多芯片独立软件模块；总体安全等级目标 Level 1。
- 批准模式：`fips` feature 编译单元，由 `policy::Approval` 与
  `fips_mode_provider()` 门控；非批准算法（X25519、Ed25519、
  ChaCha20-Poly1305）在批准模式下不出现在套件清单中。
- 模块边界：crate 编译产物；无 C/汇编/`unsafe`（crate 级
  `#![forbid(unsafe_code)]`）。

### 6.2 端口与接口（§2）

软件模块无物理端口。逻辑接口 = `ferritls-core` 公共 API：数据输入/
输出（密钥、消息、密文）、控制输入（模式选择）、状态输出
（`Error` 枚举）。TLS 协议行为属边界外（rustls + 适配层）。

### 6.3 角色、服务与认证（§3）

- 角色：单一操作者角色（Crypto Officer / User 合一，软件库惯例）。
- 服务：全部公开 API；不经认证即全部可用（Level 1 无认证要求）。
- CSP 访问：私钥/标量/共享秘密仅经 ZeroizeOnDrop 类型持有，不落盘。

### 6.4 物理安全（§4）

不适用（纯软件模块）。

### 6.5 操作环境（§5）

- 修改性：非可修改（Non-Modifiable）——库以编译产物分发，不含脚本
  解释器。
- 环境：Rust 工具链目标平台（win/linux/macos，x86_64/aarch64）；
  CI 门禁当前只覆盖 Linux x86_64，其他平台由本地/下游验证。
  送审时锁定 rustc 版本、目标三元组与编译环境（`simd` feature 需
  `RUSTC_BOOTSTRAP=1`；ChaCha20 通道宽度由目标特性决定，快照须记录
  所用 target-feature 组合）。无 OS 服务依赖（熵除外）。

### 6.6 密码算法（§6，SP 800-140D 口径）

| 算法 | 标准 | 状态（批准模式） | 证书 |
|---|---|---|---|
| AES-128/256-GCM | SP 800-38D | 批准 | 待 CAVP（阶段 B） |
| AES-128/256-CCM | SP 800-38C | 批准（算法级支持全 M ∈ {4..16 偶数}；TLS 批准套件面仅 M=16——CCM_8 仅默认模式） | 待 CAVP |
| SHA-256/384/512 | FIPS 180-4 | 批准 | 待 CAVP |
| HMAC-SHA-2 | FIPS 198-1 / SP 800-107r1 | 批准 | 待 CAVP |
| HKDF-SHA-2 | SP 800-56C r2 | 批准 | 待 CAVP |
| ECDSA P-256/384 | FIPS 186-5（RFC 6979 nonce） | 批准 | 待 CAVP |
| RSA-PSS / RSA-PKCS#1 | FIPS 186-5 | 批准（PKCS#1 v1.5 仅限遗留验证用途，SP 800-131Ar2 口径） | 待 CAVP |
| AES-256-CTR DRBG | SP 800-90A | 批准（RBG） | 待 CAVP |
| ECDH P-256/384 | SP 800-56A r3 | 批准（KAS） | 待 CAVP |
| SHA3-224/256/384/512、SHAKE-128/256 | FIPS 202 | 批准 | 待 CAVP |
| ML-KEM-512/768/1024 | FIPS 203 | 批准（KEM；参数例外：512 的 η₁=3、1024 的 (du,dv)=(11,5)；混合组合批准规则见 SP 800-56C r2 与 SP 800-227） | 待 CAVP |
| X25519、Ed25519、ChaCha20-Poly1305 | — | 非批准（Allowed but not approved；X25519 仅经 X25519MLKEM768 混合进入批准模式） | — |
| SM3（M9.1）/ SM4（M9.2）/ SM2（M9.3，国密，`sm` feature 默认关闭） | GB/T 32905/32907/32918，RFC 8998 | 非批准（sm 开启时仅默认模式提供；送审构建 sm 不开，编译产物不含国密密码学——见 docs/SM.md） | — |

注（M8.6）：批准模式的 TLS 1.2 套件面 = GCM×4（ECDHE_RSA/ECDSA ×
AES-128/256）+ AES-128/256-CCM M=16（仅 ECDSA）；ChaCha20-Poly1305 与
CCM_8 仅默认模式。TLS 1.2 的 AES-CCM 套件按 RFC 6655 §3 使用默认 PRF
（HMAC-SHA-256），与 AES 密钥长度无关；AES-256-GCM 套件使用 SHA-384。
批准模式的 TLS 1.2 握手签名面同样排除 Ed25519（EdDSA 非批准）：TLS
1.2 的 ServerKeyExchange/CertificateVerify 方案取自套件级 `sign`
清单，故 4 个 ECDSA 套件使用独立的批准实例（仅 ECDSA P-256/P-384）；
TLS 1.3 由 provider 级验证算法表排除，机制不同。

注（M8.5）：QUIC 包保护（RFC 9001）不引入新算法——GCM 套件的 QUIC
用途为同一 AEAD 于 §5.3 的 nonce 构造（IV ⊕ packet number）；AES
头保护为 AES 单块 ECB（SP 800-38A 批准用途）；ChaCha20 头保护属
非批准套件的同一用途；CCM 不参与 QUIC。密钥派生复用 HMAC/HKDF
（"quic key/iv/hp" label），边界内无新代码路径。

### 6.7 密钥管理（§7）

- 密钥生成：ECDSA/ECDH 标量由 DRBG（批准 RBG）生成，私钥算术上处于
  [1, n−1]；RSA 密钥生成不在边界内（密钥经外部加载）。
- 密钥建立：ECDH 短暂-短暂（TLS 1.2/1.3 ECDHE），公钥做在曲线检查；
  共享秘密全零拒绝（小阶点）。
- 密钥输入/输出：PKCS#8 DER 解析（边界内，申报为支撑功能）；明文
  密钥不出现在日志/错误（错误枚举不含秘密内容）。
- 零化：全部持 CSP 类型实现 `Drop`→zeroize（ARCHITECTURE §6 清单）；
  中间值按作用域清零。密钥存储：无持久化（内存库）。

### 6.8 EMI/EMC（§8）

不适用（纯软件模块）。

### 6.9 自检（§9）

- 上电自检（`selftest::ensure_passed`，任一失败进入错误状态拒绝服务
  直至重置）：已知答案测试 **21 项**——SHA-256/384/512、
  SHA3-224/256/384/512、HMAC-SHA-256、HKDF-SHA-256/384、
  AES-128/256-GCM（加解密+篡改检测）、AES-128/256-CCM（往返+篡改）、
  ECDSA P-256/P-384（RFC 6979）、RSA PKCS#1 v1.5、RSA-PSS/SPKI
  链路、ML-KEM 三参数集——另加 CTR-DRBG CAVP 流程 KAT（锚定见
  VECTOR-PROVENANCE.md selftest 行）；完整性测试阶段 B 送审形态为
  校验和方案（软模块惯例），当前以 KAT 全绿 + `--locked` 构建近似，
  送审前补齐。
- 条件自检：DRBG 健康测试（RCT C=3 + 有界 APT，实例化时执行）；
  DRBG 每次生成前以 128 位 OS 熵重播种（Go 模块同策略）。

### 6.10 设计保证（§10）

- 配置管理：git 单一 main 分支 + conventional commits + 锁定快照
  （送审 tag）；CI（fmt/clippy/Linux x86_64 test/deny）为提交门禁。
- 文档：本文件 + ARCHITECTURE.md + AGENTS.md（含实现陷阱清单）。
- 开发工具：cargo/rustc 锁定版本；无第三方构建脚本进入边界。

### 6.11 其他攻击缓解（§11）

- 侧信道：常数时间纪律见 AGENTS §5.1/§5.2（比较/选择用 subtle、
  蒙哥马利阶梯固定模式、ECDSA 标量盲化、RSA 乘法盲化 M4c、GHASH
  H 倍数表公开索引、AES 位切片零查表、查表判据二分）。软实现残余
  风险在 README 声明。
- 攻击者可控输入不 panic：Wycheproof 2349 用例 + fuzz CI（M7）。
