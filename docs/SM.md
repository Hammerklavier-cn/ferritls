# 国密（ShangMi）支持：计划、决策与已核实事实

> 状态：M9.1（SM3 + HMAC/HKDF-SM3）、M9.2（SM4 + SM4-GCM/CCM）
> 完成（2026-11-27）、M9.3（SM2 曲线/ECDH/签名/装载）完成
> （2026-11-30）、M9.4（RFC 8998 适配层 + Tongsuo 握手仲裁）完成
> （2026-12-01）。里程碑出口条件与完成记录在 `docs/ROADMAP.md`。
> 本文件是国密方向的权威事实记录——修订实现前先读本文件与
> AGENTS.md §5（AGENTS.md 规则 9：文档先行）。

## 1. 范围与决策（2026-11-27 定稿）

**做**：RFC 8998（ShangMi Cipher Suites for TLS 1.3）完整接入——
SM2 签名 + curveSM2 ECDHE + SM4-GCM/CCM + SM3，经 rustls
CryptoProvider 提供。

**不做**：

- **TLCP（GB/T 38636）/ GM/T 0024**：双证书（签名+加密）、SM2
  密钥交换协议（GB/T 32918.3）与不同的握手状态机，rustls 的
  CryptoProvider 模型无法表达，需 fork 协议层——不在本仓库范围。
- **ZUC / SM9**：与 TLS 无关。
- **SM2 公钥加密（GB/T 32918.4）与 SM2 密钥交换协议**：RFC 8998
  不需要（§3.4 明确密钥交换就是普通 ECDHE，禁用 SM2 密钥交换协议）。

**代码位置**：`ferritls-core` 内，`sm` cargo feature 门控，**默认
关闭**。理由：符合非批准算法在边界内的现有先例（X25519/Ed25519/
ChaCha20），复用全部基础设施（ct/zeroize/fields/宏）；feature 默认
关闭使 FIPS 送审编译产物（`--features fips`，sm 不开）天然不含
国密代码，边界实际不膨胀。`ferritls-rustls` 经 `sm =
["ferritls-core/sm"]` 转发（M9.4）。

**命名（2026-12-02 更名）**：feature 与公开 API 原名 `gm`（国密
GuoMi），0.9.2 发布前统一更名 `sm`——与 RFC 8998 的 ShangMi 术语及
SM2/SM3/SM4 算法族对齐，国际语境辨识度更高。`gm` 名从未出现在任何
已发布版本（crates.io 停在 0.6.0，早于 M9），零下游影响。范围：
feature、`sm_provider()`、`sm` 模块、cfg 门控、CI job（`test-sm*`）、
测试文件名与本文件名（GM.md → SM.md）。**不改**：协议固定字符串
（RFC 8998 握手 ID `TLSv1.3+GM+Cipher+Suite`）、GM/T 标准号、
第三方名（gmssl/GmSSL/gmcrypto-core）与中文行文的"国密"措辞。

**严格 profile 与混合栈**：`default_provider()` 在 sm 下把 SM 套件/
curveSM2/SM2 验证算法**追加**到普通混合 provider，组与证书类型仍可
自由组合（SM 套件可协商 X25519MLKEM768 或 RSA 证书），**不是**
RFC 8998 的严格 profile。严格仅国密配置使用
`ferritls_rustls::sm_provider()`（M9.4 修正，非 fips 构建）：只装配两
SM 套件、curveSM2、sm2sig_sm3-only 验证集与只接受 SM2 PKCS#8 私钥的
key provider，满足 RFC 8998 §3.3.1.1/§3.3.1.2/§3.3.2/§3.3.3/§3.3.4。
两者都非 FIPS 批准。

**FIPS 定位**：SM2/SM3/SM4 全部**非批准**（`Approval::NonApproved`
口径，同 ChaCha20/Ed25519）——永不进 fips 套件清单，上电自检不
覆盖，rustls `fips()` 恒 false 不受影响。适配层套件装配双重门控：
`#[cfg(all(feature = "sm", not(feature = "fips")))]` + 策略过滤
（M9.4）。RFC 8998 本身是 Informational RFC，IETF 不推荐其套件——
README/文档措辞不得暗示任何合规背书。

## 2. 已核实的 rustls 0.23.46 事实（本地源码逐行确认）

- `CipherSuite` / `SignatureScheme` / `NamedGroup` 经 `enum_builder!`
  宏均带 `Unknown(u16)` 变体——第三方可注册 RFC 8998 码点：
  - 套件 `TLS_SM4_GCM_SM3 = 0x00C6`、`TLS_SM4_CCM_SM3 = 0x00C7`
  - 签名方案 `sm2sig_sm3 = 0x0708`
  - 曲线组 `curveSM2 = 0x0029`（十进制 41）
- `SignatureScheme::supported_in_tls13(0x0708)` 通过：denylist 只挡
  NONE/MD5/SHA1/SHA224 哈希与 Anonymous/RSA/DSA 签名；0x0708 的
  哈希字节 7 → `HashAlgorithm::Unknown`，`algorithm()` 对 Unknown
  返回 **None**（match 只认命名变体），均不在 denylist，且
  `verify_tls13_signature` 只检查 `supported_in_tls13`。
- 客户端 `schemes.retain(|s| s.algorithm().is_some())` 过滤
  （client/hs.rs）**仅在 provider 完全没有 TLS 1.3 套件时**触发——
  我们提供 TLS 1.3 套件，Unknown 方案正常进入 signature_algorithms。
  TLS 1.3 服务端路径不按 `algorithm()` 过滤。
- rustls-webpki 0.103.16 对 SPKI 与签名 AlgorithmIdentifier 是
  **逐字节比对 + trait 扩展**（signed_data.rs），无硬编码曲线/OID
  白名单——SM2 验证算法照 `verify.rs` 现有模式接入即可。
- **SM 两套件的 `extract_keys` 恒 `Err(UnsupportedOperationError)`**：
  rustls `ConnectionTrafficSecrets` 无 SM4 变体（CCM 同款事实）。
  KeyLog 不受影响——rustls 直供原始 traffic secret（AGENTS §4）。
- SM 套件 `quic: None`（RFC 9001 以 AES-GCM 为强制基准；RFC 8998
  套件 DTLS-OK = No）。
- 密钥调度：SM3 输出 32 B / 块 64 B，与 SHA-256 同形状；
  `HkdfUsingHmac`/`PrfUsingHmac` 辅助器直接复用（HMAC-SM3）。
- RFC 8998 套件**仅 TLS 1.3**（§3.1 MUST NOT 用于旧版本）——不做
  TLS 1.2 SM 套件。

## 3. RFC 8998 算法要点与陷阱

- **双 ID 语义（§3.2.1，最易错点）**：SM2 签名的 ZA 计算输入 ID
  分两套——
  - 握手 CertificateVerify：`"TLSv1.3+GM+Cipher+Suite"`（23 字节）
  - 证书链验证（Certificate 消息内证书签名）：`"1234567812345678"`
    （16 字节，GM/T 0009-2012 默认 ID）
  - core 签名 API 显式接收 ID 参数；适配层 Signer 固定前者。
    **验证侧（M9.4 修正）**：rustls 的 webpki 链校验与
    `verify_tls13_signature` 共用同一 `SignatureVerificationAlgorithm`
    （trait 无上下文参数），但两类待验消息的**形态是协议固定的**：
    TLS 1.3 CertificateVerify 以 64 个 `0x20` 开头（RFC 8446 §4.4.3），
    证书/CRL TBS 是 DER SEQUENCE（首字节 `0x30`）。`Sm2SigSm3` 据此
    精确分派：64×`0x20` → 握手 ID，否则 → 证书默认 ID；不再“两个 ID
    都试”，因此握手 ID 签发的证书不会被当作默认 ID 证书接受。
  - CA 可能用其他 ID 签证书（RFC 提示 SHOULD 自行确认）——本实现
    证书链只接受默认 ID。
- **密钥交换 = SM2 曲线上的普通 ECDHE**（§3.4）：共享秘密取 x
  坐标，同 P-256 形态；**不是** GB/T 32918.3 的 SM2 密钥交换协议。
- SM2 签名：ZA = SM3(ENTL‖ID‖a‖b‖Gx‖Gy‖Px‖Py)，e = SM3(ZA‖M)；
  签名 DER SEQUENCE{r, s}（同 ECDSA 编码形态）。**nonce 策略**：
  GB/T 32918.2 要求随机 k ∈ [1, n−1]——经 OS 熵生成，`Result`
  传播 `EntropyFailed`（不套用 ECDSA 的 RFC 6979 纪律；侧信道
  设计说明随实现 PR，P-256 先例）。
- SM4-CCM 参数（§3.5.2）：nonce = 12、tag = 16、q = 3——与现有
  TLS CCM 引擎形状完全一致。SM4-GCM：nonce 12、tag 16（同 AES-GCM）。
- SM2 曲线参数（§3.2.1 全文给出）：256 bit 素数域，a = −3 mod p
  （与 P-256 同形，可复用 a=−3 优化）；`fp_field!` 4 limb 实例。
- 官方向量：RFC 8998 附录 A（SM4-GCM / SM4-CCM 各一组）；
  GB/T 32905-2016（SM3 两组）、GB/T 32907-2016（SM4 含 10⁶ 迭代）、
  GB/T 32918.2（SM2 签名示例）。Wycheproof 不覆盖 SM 算法——
  对抗性测试自建；另有社区参照差分（§5.3）。

## 4. 已钉住的 DER 事实（自编译 OpenSSL 3.5.5 实测，2026-11-27）

样本：`/tmp/opencode/sm-check/`（sm2.key/sm2.pk8/sm2.crt）。

- **签名 AlgorithmIdentifier**（SM2-with-SM3，OID 1.2.156.10197.1.501，
  **参数 absent**）：完整 DER `30 0a 06 08 2a 81 1c cf 55 01 83 75`；
  `signature_alg_id()` 返回 SEQUENCE 内容 =
  `06 08 2a 81 1c cf 55 01 83 75`。
- **SPKI AlgorithmIdentifier**（id-ecPublicKey + SM2 曲线 OID
  1.2.156.10197.1.301）：完整 DER
  `30 13 06 07 2a 86 48 ce 3d 02 01 06 08 2a 81 1c cf 55 01 82 2d`；
  `public_key_alg_id()` 返回 SEQUENCE 内容 =
  `06 07 2a 86 48 ce 3d 02 01 06 08 2a 81 1c cf 55 01 82 2d`。
- **PKCS#8**：AlgorithmIdentifier = id-ecPublicKey + SM2 曲线 OID
  参数，内层 RFC 5915 ECPrivateKey——**与 P-256 完全同构**，
  `der.rs` 只需认新曲线 OID。
- webpki 传入的 public_key = 未压缩 SEC1 点（BIT STRING 内容），
  同 P-256。

## 5. 仲裁环境（实测确认）

### 5.1 自编译 OpenSSL 3.5.5（原语/证书层仲裁）

- 路径 `/usr/local/bin/openssl`，库在 `/usr/local/lib64/`。
  **非交互 shell 不继承 bashrc alias**——调用必须显式
  `LD_LIBRARY_PATH=/usr/local/lib:/usr/local/lib64/`（否则加载
  系统 /lib64 库，SM2/SM4 被 Red Hat 构建裁剪）。测试代码经
  env 驱动路径（`FERRITLS_SM_OPENSSL`，默认 /usr/local/bin/openssl）。
- 已验证能力：
  - SM3：`dgst -sm3`（"abc"/空串/64 字节官方向量逐字节一致）
  - SM4：`enc -sm4-ecb/cbc/ctr`（GB/T 32907 标准向量一致）；
    SM4-GCM/CCM 为 EVP 算法（无直接 CLI，模式层靠 RFC 8998 向量）
  - SM2 密钥：`ecparam -name SM2 -genkey`；PKCS#8 转换正常
  - SM2 证书：`req -new -x509`（SM2-with-SM3）+ `verify` 通过
  - SM2 任意 ID 签名/验证：
    `pkeyutl -sign/-verify -rawin -digest sm3 -pkeyopt distid:<ID>`
    ——**参数名是 `distid`，不是 `sm2_id`**（后者在 3.5 报
    "command not supported"）。双 ID 签名交叉验证失败语义已实测。
- **坑**：系统 openssl.cnf 的 `keyid:nonss` 选项被该构建拒绝——
  证书生成需 `-config /dev/null` 或专用最小配置。
- **坑（2026-12-01 实测，M9.4）**：该构建 SM2 **默认签名 ID 为空**
  （不是标准 `1234567812345678`）——`pkeyutl -sign` 不带 distid、
  `req`/`x509` 不带 `-sigopt distid:` 的产物都按空 ID 计算 ZA。
  证书生成必须显式 `-sigopt distid:1234567812345678`（再生成命令
  见 interop tests/certs/README.md）；`openssl verify` 亦按空 ID
  验证，对标准 ID 链报 certificate signature failure——证书签名
  自检用 `pkeyutl -verify -rawin -digest sm3 -pkeyopt distid:...`
  对提取的 TBS/签名/签发者公钥。M9.3 的签名交叉不受影响（当时
  双侧均显式 distid）。
- **不能做**：TLS 层 SM 套件握手（3.5.5 无 RFC 8998 套件；上游
  4.0 才合入，2026-03）；**SM2 普通 ECDH derive**（2026-11-30 实测：
  SM2 密钥类型无 exchange 操作，`pkeyutl -derive` 报 "operation not
  supported for this keytype"；显式曲线参数编码同样被识别为 SM2）。
  curveSM2 ECDH/点运算的独立仲裁改用第三方 `ecdsa` Python 库
  （任意曲线支持，`pip install ecdsa`；tools/gen_sm2_vectors.py）。

### 5.2 Tongsuo（握手级仲裁，M9.4 已落地）

RFC 8998 握手互操作的独立对手盘（自编译 OpenSSL 只能仲裁原语/
证书层）。**构建记录（2026-12-01）**：

- 版本 **8.4.0**；GitHub 直连本机不通，经镜像
  `https://gh-proxy.com/https://github.com/Tongsuo-Project/Tongsuo/archive/refs/tags/8.4.0.tar.gz`
  下载（codeload 断点续传亦不稳定）；Gitee 无匿名镜像。
- 构建：`./config --prefix=/tmp/opencode/tongsuo-install no-shared
  no-tests && make -j && make install_sw`（约 3 分钟，perl/make/cc
  与 OpenSSL 同源）；产物 `/tmp/opencode/tongsuo-install/bin/openssl`
  （`version` 显示 Tongsuo 8.4.0 / OpenSSL 3.0.3 兼容层）。
- 能力实测：`-ciphersuites TLS_SM4_GCM_SM3:TLS_SM4_CCM_SM3` 可用；
  SM2 曲线在 `ecparam -list_curves`；`s_server`/`s_client` 支持
  `-groups curveSM2`。
- **CLI 形态**：TLS 1.3 套件经 `-ciphersuites`（`-cipher` 是
  TLS 1.2 面）；`s_server -www` 对任何请求回 HTTP 状态页（含
  `Cipher is <套件名>`，仲裁断言锚）；`s_client -CAfile` 走真实链
  校验。**不要加 `-naccept 1`**——就绪探测的 TCP 连接会消耗 accept
  计数导致服务端提前退出。
- 仲裁测试：`crates/ferritls-interop/tests/tongsuo.rs`（linux + sm +
  非 fips 门控），`FERRITLS_TONGSUO=<二进制路径>` 启用，未设置显式
  跳过。`s_client` 侧必须带 `-verify_return_error` 与
  `-verify_hostname localhost`（否则证书校验失败仍可能继续），
  双向握手循环均有 deadline。本地命令：
  `FERRITLS_TONGSUO=/tmp/opencode/tongsuo-install/bin/openssl cargo test -p ferritls-interop --features sm --test tongsuo`。
  两套件 × 双向 8/8 稳定（测试串行锁防 free_port 竞态）。
- **CI 不含 Tongsuo 腿**：源码构建 + Rust 编译超 medium 档预算
  （AGENTS §6.4）——CI 的 sm 互操作腿只跑自互操作矩阵（simd +
  `test-sm-scalar` 标量腿），Tongsuo 仲裁为本地/发布前验证项，覆盖
  缺口在此显式记录。

### 5.3 社区参照差分测试（原语层，`tests/sm_differential.rs`）

官方 KAT 只给少量固定示例，无法覆盖随机长度/分块/标量形态。M9 另以
**两个独立代码基**做差分，防止“官方向量全绿但实现只对示例正确”：

| 参照 | 版本 | 覆盖 |
|---|---|---|
| RustCrypto `sm3` | 0.5 | SM3 随机长度（0–130 全长度 + 填充边界 + 64 KiB）、流式分块 |
| RustCrypto `sm4` | 0.6 | SM4 单块加解密 512 组随机密钥/明文，双向互解 |
| RustCrypto `sm2` | 0.14 | 公钥 `d·G`、ECDH x 坐标、签名双向互验（双 ID/空 ID/二进制 ID）、标量边界、公钥解析接受面 |
| `gmcrypto-core` | 1.21 | HMAC-SM3/HKDF-SM3、SM4-GCM/CCM（RustCrypto 无 SM4 AEAD）、SM2 验证 |

固定锚：RustCrypto 仓库的 OpenSSL 生成 SM2 向量
（`ID=example@rustcrypto.org`, `M="testing"`）；`gmcrypto-core` 的
gmssl 3.1.1 SM4-GCM KAT 与 OpenSSL 3.x EVP SM4-CCM KAT（仅取
nonce 12 / tag 16 的本实现参数面）。另含 `[s]G+[r+s]P=O` 的
SM2 无穷远点伪造拒绝用例（与 RustCrypto 的
`verify_rejects_point_at_infinity` 同构）。

这些 crate **只**是 `ferritls-core` 的 dev-dependencies：不进入发布
依赖、不进入 FIPS 边界，`sm` 关闭时测试文件编译为空。运行：

```bash
cargo test -p ferritls-core --features sm --test sm_differential
cargo test -p ferritls-core --no-default-features --features sm \
  --test sm_differential          # 标量回退腿
```

来源与版本固定记录见 docs/VECTOR-PROVENANCE.md；升级任一参照 crate
必须重跑本文件并在 PR 说明差异（参照实现本身也可能有 bug，故保留
官方 KAT 作为最终仲裁）。

### 5.4 SM4 与 OpenSSL 性能差距根因（2026-12-02 调研）

矩阵 `sm4-ecb-16384` 锚点：ferritls-simd ~603 µs vs OpenSSL ~77 µs
（~7.8×）。**读 OpenSSL 3.5.5 源码（`crypto/sm4/sm4.c`，x86_64 走纯 C，
asm 仅 armv8/riscv64）定位根因**：

- OpenSSL 的轮函数 `SM4_T(X) = T0[X>>24] ^ T1[X>>16] ^ T2[X>>8] ^ T3[X]`
  是**以秘密字节为下标的 T-table 查表**（`SM4_SBOX_T0..3`，预计算
  `L(SBOX[·])` 的 4 个旋转副本）。每轮 4 次查表 + 4 次 XOR ≈ 10 周期，
  32 轮 ≈ 320 周期/块 → ~75 ns/块。源码注释自承首尾 4 轮改用逐字节
  S-box 只是「some protection from cache based side channels」——
  **整体非常数时间**（缓存时序泄漏 secret 下标）。
- 本实现 τ 是 **256 项掩码全扫描**（AGENTS §5.1 禁止秘密下标查表，
  与 AES 禁 T-table 同纪律），每轮 ~60–90 周期。**差距的本质是常数
  时间纪律的代价，不是实现缺陷**——不能照搬 OpenSSL 的查表形态。

**追平的正路 = 位切片代数 S-box（与 AES 同路线，已落地）**：把 S-box
算成 GF(2^8) 逆元 + 仿射的固定布尔电路（零查表、零秘密相关控制流），
批路径每字节 ~100–500 平面操作替代 256 项扫描。

- **可行性判据**：`tools/derive_sm4_sbox.py` 验证 SM4 S-box 的差分谱
  == 域逆元谱（均匀度 4，仿射不变量）→ SM4 仿射等价于 inv。
- **分解已求出（2026-12-02，CryptoMiniSat）**：
  `S(x) = N·inv_p(M·(x ⊕ x0)) ⊕ cA`，**p=0x1F5、x0=117、cA=0xD3**，
  M/N 为一般 8×8 线性映射（矩阵见 `tools/sm4_sbox_decomp.json`）。
  求解器 `tools/derive_sm4_affine_sat.py`：未知量 R=N⁻¹、M（128 bit），
  约束 `(R·W(t))·(M·t)=1`（W(t)=S(t⊕x0)⊕S(x0)）编码为**域乘法器电路**
  （每 t 的 a=R·W、b=M·t 中间信号 + 64 AND 门 + 乘积位 XOR clause，
  全小 clause）——关键教训：单项式 relinearization 展开会产生数百
  文字的大 XOR clause，CryptoMiniSat 传播极慢（24 min 未结）；电路
  编码 41 s 求解。x0 由「一致性扫描」定位（仅 x0=117 使方程组相容）。
  分解经全 256 输入穷举对照 SBOX 通过。
- **电路生成与落地**：`tools/gen_sm4_bitslice.py` 由分解生成
  `bs_mul/bs_sq`（p=0x1F5 折叠）+ `bs_sbox_sm4`（输入仿射→x^254
  加法链→输出仿射），已在 `sm4.rs::ctr_bitslice` 落地为批量 CTR 路径
  （u64 标量档 + `Simd<u64,L>` 宽档，复用 aes.rs Plane 形态），全 256
  输入 + 批量边界 oracle 守护。**GCM 16 KiB：默认档 −66.7%、AVX2
  −65.8%、AVX-512 −71.2%**（BENCHMARKS §5.9）——批量 CTR 吞吐已
  **反超** OpenSSL 的逐块 T-table（位切片批处理摊销优于每块查表）。

**仍存差距**：孤立单块（CCM CBC-MAC 串行链、矩阵 sm4-ecb 锚点经
`encrypt_block` 逐块 API）仍走 ct 掩码扫描——位切片单块浪费 63 lane
（AES 单块先例），标量 x^254 代数逆元运算量并不优于 LLVM 已向量化
的扫描。完全追平孤立单块需塔域标量逆元（更少运算）或边界外
GFNI/SM4-NI 硬件后端，属后续候选。**不得以秘密下标查表「优化」掉。**

## 6. 里程碑拆分（出口条件详见 ROADMAP）

| 里程碑 | 内容 | 状态 |
|---|---|---|
| M9.1 | SM3 + HMAC-SM3 + HKDF-SM3（core，`sm` feature） | 完成 2026-11-27 |
| M9.2 | SM4 + SM4-GCM/CCM（GCM 引擎按 `CcmAes` 先例泛化；不预写 ops trait） | 完成 2026-11-27 |
| M9.3 | SM2 曲线/ECDH/签名/密钥装载（随机 k + 盲化设计说明） | 完成 2026-11-30 |
| M9.4 | 适配层 RFC 8998 集成 + Tongsuo 握手仲裁 + SM2 证书链 + CI 扩腿（含严格 `sm_provider()`） | 完成 2026-12-01 |

**M9.3 门控例外（2026-11-30 决策）**：`der.rs` 的 SM2 曲线 OID
常量、`ParsedPrivateKey::Sm2` 变体与解析分派**不**随 sm 门控——
纯 DER 分派无密码学，保证 ferritls-rustls 的穷举 match 在任意
feature 组合下编译（cargo feature unification 允许 core/sm 开而
rustls/sm 关）。SM2 密码学实现（fields/ecdh/sign）全部 sm 门控
不变；FIPS 送审产物不含 SM2 密码学。ferritls-rustls 的 `sm` 转发
feature 自 M9.3 起存在（KeyLoader 的 Sm2 臂 M9.3 返回显式错误，
M9.4 替换为真实装配）。

复用面：SM3 → `sha2.rs` 形态；SM4 → AES ct 纪律 + gcm/ccm 引擎；
SM2 → `fp_field!`/`sw_curve!` + `sign.rs`/`der.rs` 模式；适配层 →
cipher/kx/sign/verify 全套现有模式。

## 7. 风险登记

- **GCM 引擎泛化**（M9.2）触碰热路径——既有 AES 向量一行不改
  全绿是硬门，基准前后对比（BENCHMARKS 工作流）。
- **SM2 随机 k 重试循环与盲化**（M9.3）是侧信道最高风险点——
  设计说明先写（AGENTS §5.2 P-256 先例）。**实施中发现**（2026-11-30）：
  盲化阶梯 madd 等点退化对小标量高频（旧"概率 ~2⁻²⁵⁶ 不可达"注记
  仅对均匀随机标量成立）——`add_or_copy` 完备化修复 + ecdh/sign
  基准前后对比，详见 ROADMAP M9.3 出口条件 5。
- **CI 预算**：test-sm 独占 medium；超时就拆腿（AGENTS §6.4）。
- **Tongsuo 构建**（M9.4）：CI 容器内可行性需提前验证；退路 =
  自互操作 + 原语仲裁 + 显式记录覆盖缺口。
- SM4 软件性能初期较低（掩码 S-box）——2026-12-02 性能轮已落地
  SIMD 字节并行 CTR 批 + SM2 公钥缓存 + SM3 融合扩展（数字与
  常数时间声明见 BENCHMARKS §5.9 / ROADMAP 同日条目）；位切片
  SM4 S-box 属后续候选大轮，正确性优先（AGENTS §5.5）。