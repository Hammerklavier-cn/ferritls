# ferritls 基准测试指南

基准体系回答一个问题：**当前实现到底多慢、慢在哪、改动后有没有回归**
——AGENTS.md §5.5「先正确，后快」纪律的度量前提；§8 的跨后端矩阵
在此之上补第三问：**离 OpenSSL 的绝对差距还有多远**。工具为
[criterion](https://github.com/bheisler/criterion.rs)（0.8），以
dev-dependency 挂在 `ferritls-core` / `ferritls-interop` /
`ferritls-backend-x86_64` 上（dev 目标不进入 FIPS 边界）。CI 只做
编译冒烟（`cargo bench --no-run`）；实际测量在本地进行，不作为门禁。

## 1. 基准清单

| bench target | crate | 测量内容 | 吞吐单位 |
|---|---|---|---|
| `aead` | ferritls-core | AES-128/256-GCM、AES-128-CCM（TLS 参数集）、ChaCha20-Poly1305 的 seal/open，输入 1350 B（典型 TLS 记录）与 16 KiB，AAD 5 B；`sm` feature 下另含 SM4-GCM/SM4-CCM（RFC 8998 参数集）同形态案例 | Bytes |
| `hash` | ferritls-core | SHA-256/384 流式、HMAC-SHA256、HKDF-SHA256 extract/expand；`sm` feature 下另含 SM3/HMAC-SM3/HKDF-SM3 | Bytes |
| `ecdh` | ferritls-core | X25519 / P-256 / P-384：`public_key`（纯标量乘）与 `diffie_hellman`（含公钥解析、在曲线检查、盲化）；`sm` feature 下另含 curveSM2 | — |
| `sign` | ferritls-core | ECDSA P-256/384（RFC 6979）、Ed25519、RSA-2048（PKCS#1 v1.5 与 PSS）sign/verify；`sm` feature 下另含 SM2（随机 k，签名消耗 OS 熵） | — |
| `drbg` | ferritls-core | CTR-DRBG 生成 32 B——**含每次 generate 的 128 位 OS 熵重播种**（AGENTS.md §5.3 策略），即真实部署成本 | — |
| `kem` | ferritls-core | ML-KEM-512/768/1024 三参数集的 keygen / encaps / decaps（确定性入口） | — |
| `handshake` | ferritls-interop | TLS 1.3 内存全握手（sans-I/O 方向缓冲驱动）：ferritls × X25519 / P-256 / X25519MLKEM768 + **ring 同套件基线**，AES-128-GCM。**软件路径**（不安装后端） | Elements |
| `records` | ferritls-interop | 记录层微基准：真实握手导出 traffic secret 后直接驱动 `RecordEncrypter`/`RecordDecrypter`（GCM-128 / ChaCha20-Poly1305 / CCM M=16 / CCM_8 M=8，1350 B 与 16 KiB）；CCM 无 `ConnectionTrafficSecrets` 变体，用固定测试密钥 | Bytes |
| `tls12` | ferritls-interop | TLS 1.2（M8.6）：记录层 seal/open 经 `Tls12AeadAlgorithm` 公开面（GCM-128/256、ChaCha、CCM-128/256 M=16、CCM-128 M=8 × 1350 B / 16 KiB）+ 内存全握手（GCM-128 × X25519/P-256、CCM-128 × X25519 + ring 基线）。**软件路径**；`tls12` feature 门控 | Bytes / Elements |
| `tls12_ni` | ferritls-interop | 与 `tls12` 同法，启动时安装 AES-NI + SHA-NI 后端（仅 x86_64；分属二进制，互不污染） | Bytes / Elements |
| `aead_ni` | ferritls-backend-x86_64 | 软/Ni 逐记录对照：AES-128/256-GCM 与 AES-128/256-CCM（M=16）seal/open（Ni 侧经 token 直构，两路径同进程独立测） | Bytes |
| `hash_ni` | ferritls-backend-x86_64 | SHA-256 软/Ni 对照（同 core `hash` 案例，分安装前后） | Bytes |
| `handshake_ni` | ferritls-interop | 与 `handshake` 同法，**启动时安装 AES-NI 后端**（仅 x86_64；分属二进制，互不污染） | Elements |
| `openssl_matrix` | ferritls-interop | 跨后端 × OpenSSL 原语对照（§8）：AEAD/哈希/ECDH/签名/SM 35 案例 × {标量, simd, simd+Ni, openssl 锚点}；simd 与 simd+Ni 经组间安装桥同进程测，标量腿由 `tools/bench_matrix.py` 以 `--no-default-features --features tls12,sm` 驱动；启动时跨实现交叉自检 | Bytes / Elements |

要点：密钥/输入固定种子确定性构造，bench 循环内不调 OS 熵（唯一例外
`drbg/generate-32b` 的重播种——那是被测语义的一部分）；`handshake`
每次迭代 = 一次完整握手，每案例先验证配置可用、套件钉扎正确；RSA 用
内嵌 hex 的本地生成测试密钥。

## 2. 运行

```bash
cargo bench --workspace                     # 全部（完整一轮约 10–20 分钟）
cargo bench -p ferritls-core --bench aead   # 单 crate / 单目标
cargo bench -p ferritls-core --bench aead -- gcm128           # 子串过滤
cargo bench -p ferritls-core --bench ecdh -- ecdh/p256-dh --exact  # 精确单例
cargo bench -p ferritls-core --bench sign -- --sample-size 10 \
    --warm-up-time 0.3 --measurement-time 0.5                 # 快速冒烟
cargo bench -p ferritls-core --bench ecdh -- --list           # 列出案例名
cargo bench -p ferritls-core --features sm --bench aead -- sm4  # SM 案例（sm feature）
cargo run -p ferritls-interop --features sm --release --example perf  # 吞吐工具含 SM 腿
```

输出解读：`time: [min mean max]` 为 bootstrap 置信区间；带
`Throughput` 的同时给行吞吐；与上次运行比较打印 `change: […]`
（p<0.05 才标 Regression/Improvement）。HTML 报告在
`target/criterion/report/index.html`。

## 3. 基线对比（回归检测工作流）

改动密码实现 / 优化 / 换后端前后的标准流程：

```bash
cargo bench -p ferritls-core --bench aead -- --save-baseline before   # 1) 改动前
# ……2) 做改动……
cargo bench -p ferritls-core --bench aead -- --baseline before        # 3) 对比
cargo bench -p ferritls-core --bench aead -- --baseline-lenient before # 案例增删过
```

- 不显式命名时 criterion 存默认基线 `base`，下次运行的 `change:`
  即与上次对比——日常开发零配置。
- 数据在 `target/criterion/`（不入库）。
- **回归判断只认同机同会话 A/B**；跨机器、跨时间绝对值无可比性
  （实测跨会话漂移可达 ±40%+）。

## 4. 配合 profiler

```bash
# 跳过统计分析，只持续迭代 10 秒（perf / VTune / Instruments / superpmi）
cargo bench -p ferritls-core --bench sign -- rsa2048 --profile-time 10
```

## 5. 参考量级与历史 A/B 记录

**警告**：以下全部数字只用于建立直觉，随机器/会话差异巨大，不作为
任何依据；判定一律按 §3 同会话对照。§5.0 为 P1/P2 之前的旧快照
（仅动机记录），现状看 §5.1–5.7 与 ROADMAP P1/P2 节。

### 5.0 早期量级（2026-09，P1/P2 之前；AES 行已过时两个数量级）

| 操作 | 量级 |
|---|---|
| ChaCha20-Poly1305 seal 1350 B | ~3 µs |
| AES-128-GCM seal/open 1350 B | ~0.5 ms（逐位 GHASH + 按位 S-box 是当时常数时间纪律下的有意取舍，AGENTS.md §5.1；P1/P2 后提速 20×+，Ni 后端再 750×+） |
| SHA-256 流式 16 KiB | ~42 µs |
| X25519 / P-256 / P-384 标量乘 | ~63 µs / ~0.5 ms / ~2.1 ms |
| ECDSA P-256 sign / verify | ~0.51 ms / ~0.63 ms |
| Ed25519 sign / verify | ~26 ms（当时离群值 = 实现缺陷，§5.4 已修复至 ~0.22/0.24 ms） |
| RSA-2048 私钥运算 / 公钥验证 | ~2.3 ms / ~0.27 ms |
| CTR-DRBG generate 32 B（含 OS 重播种） | ~39 µs |
| 全握手 ferritls × X25519 / P-256 | ~1.5 ms / ~3.2 ms |
| 全握手 ring × X25519（基线） | ~0.11 ms（~13× 差距 = M8 后端的目标空间） |

### 5.1 M8.1 软/Ni 对照（2026-09-10，同机同会话）

AES-NI + CLMUL + SHA-NI 后端（`ferritls-backend-x86_64`）相对软件
默认路径：

| 操作 | 软件路径 | AES-NI/CLMUL | 提升 |
|---|---|---|---|
| AES-128-GCM seal/open 1350 B | ~681/~697 µs | ~5.6 µs | ~120–125×（kernel 直调化后 ~750×+，§5.2） |
| AES-256-GCM seal 1350 B | ~969 µs | ~7.0 µs | ~138× |
| AES-128-GCM seal/open 16 KiB | ~8.20 ms | ~66.5 µs | ~123× |
| SHA-256 流式 1350 B / 16 KiB | ~4.25/~45.9 µs | ~0.68/~7.8 µs | ~6×（~1.7 周期/字节） |
| HMAC-SHA256 1350 B / HKDF extract / expand-64 | ~4.56 µs / ~752 ns / ~1.74 µs | ~0.80 µs / ~150 ns / ~391 ns | ~4.5–5.7× |
| 全握手 ferritls × X25519（双 Ni） | ~2.12 ms | ~0.90 ms | ~2.35×（同日 ring ~162 µs，差距 ~13×→~5.6×） |
| 全握手 ferritls × P-256 | ~4.60 ms | ~2.61 ms | ~1.8×（ECDH/ECDSA 软实现占主导） |

教训（target_feature 与内联）：该工具链的 intrinsic 是带 feature 的
安全函数，从无 feature 上下文调用不得内联——SHA-NI kernel 未进
feature 上下文时反而比软件慢 ~20%。kernel 标 `#[target_feature]`
直调 intrinsic 才兑现收益（AES 同病，§5.2；纪律已入 AGENTS §5.5）。

### 5.2 AES/CLMUL kernel 直调化 A/B（2026-09-13，同机同会话）

`gcm.rs` 全部 kernel 标 `#[target_feature(enable = "aes,pclmulqdq")]`
直调 intrinsic（泛型 kernel 按 N=11/15 单态化）；`raw.rs` 收缩为纯
内存包装。反汇编实测：对 intrinsic 桩的真实 `callq` **103 → 0**。

| 用例（criterion 均值） | 改造前 | 改造后 | 提升 |
|---|---|---|---|
| AES-128-GCM Ni seal/open 1350 B | 3.59/4.10 µs | 0.695/0.687 µs | 5.2–6.0× |
| AES-256-GCM Ni seal 1350 B | 4.64 µs | 0.750 µs | 6.2× |
| AES-128-GCM Ni seal/open 16 KiB | 46.8/45.8 µs | 7.73/7.63 µs | 6.0×（~1.4 周期/字节） |
| AES-256-GCM Ni seal 16 KiB | 55.9 µs | 8.47 µs | 6.6× |

软路径对照用例同会话变动 0.97–1.10×（噪声本底内），提升可归因于
本次改造。Ni 对软件路径的倍数扩大到 **~750–980×**。同会话握手：
X25519 软件 1.70 ms → 双 Ni 0.954 ms（~1.8×；当日 ring 0.125 ms）；
P-256 3.48 → 2.76 ms（~1.3×）。握手提升有限是预期内：负载小，剩余
大头是 P-256 ECDH/ECDSA 软实现。

### 5.3 ML-KEM 三参数集（M8.4，2026-09-15，windows-gnu 同会话）

三原语（µs，确定性入口，`cargo bench -p ferritls-core --bench kem`）：

| 参数集 | keygen | encaps | decaps |
|---|---|---|---|
| ML-KEM-512 | 31 | 34 | 50 |
| ML-KEM-768 | 51 | 54 | 75 |
| ML-KEM-1024 | 77 | 78 | 106 |

768 与 M8.3 基线（54/53/76）同噪声带，参数化无回退。全握手（软件
路径，AES-128-GCM）：x25519 1.09 ms / x25519-mlkem768 混合 1.22 ms
（**+12%**）/ p256 2.67 ms / ring 基线 114 µs——PQ 混合开销与主流
部署经验一致，仍比 P-256 经典握手快约 2.2×。

### 5.4 Ed25519 点运算常数缓存修复（2026-09-17）

缺陷：统一加法每次调用现场派生 `2d`（含 Fermat 模逆 ≈500+ 域乘），
每次 sign/verify ~1024 次重推导压过点乘本体（§5.0 表中 26 ms 的全部
原因）。修复：`curve_d()` / `base_point()` 各以 `OnceLock` 缓存
（d 与 G 是公开曲线常数，无零化/ct 顾虑；缓存值仍由同一派生式计算，
向量测试零改动）。sign 25.927 → 0.2168 ms（**~120×**）、verify
26.065 → 0.2441 ms（**~107×**）。

余留（若另立轮次）：专用 double 公式、radix-2^51 域算术、固定基
comb——注意 `scalar_mult` 的标量是秘密，窗口表须按 AGENTS §5.1
“索引仅公开数据”判据另行论证。

### 5.5 SHA-256 滚动窗口消息调度实测回退（2026-09-17，第四例回退）

16 字滚动窗口融合进 64 轮主循环（消除栈数组）：默认慢 ~3%、+avx2
慢 ~4.7%，唯一收益在 +avx512 档（回归 +73%→+29%）。**默认基线不
允许回退**（AGENTS §5.5 性能门），已整体回退。教训：先实测再立论。
（“维持 64 字数组两段式”的结论被同日 §5.6 软流水取代；滚动窗口
方向本身的否决依旧成立。）

### 5.6 SHA-256 软流水消息调度（2026-09-17 第二轮，已采纳）

形态：保留 64 字数组，取消独立展开循环——`w[i+16]` 融合进压缩主循环
第 i 轮头部（完全展开后 `if i < 48` 为编译期常量），调度加法链与
压缩轮关键路径并行。

| 配置（sha256-stream/16384） | 两段式（旧） | 软流水（新） | 变化 |
|---|---|---|---|
| 默认（SSE2） | 42.88 µs | 36.83 µs | **−14.2%**（382→445 MB/s） |
| +avx2 | 46.24 µs | 42.57 µs | −4.4% |
| +avx512f/vl | 75.26 µs | 60.84 µs | −18.6%（回归 +75%→+65%，未根除） |

1350 B / HMAC / HKDF 各用例同步 −14%。同轮第二候选“16 字窗口分块
调度”比软流水慢 ~9%，未采纳。正确性：三配置 151 测试全绿、常数时间
形态不变。宽 ISA 残余回归（+65%）维持已知容忍项。

### 5.7 SHA-256 `std::simd` 消息调度实测回退（2026-09-17 第三轮，第五例回退）

调度步搬 `u32x4`（σ₁ 环依赖两阶段破除）：默认 ≈0、+avx2 −1.1%、
+avx512 **+7.4%（回归）**。判定否决：64 轮压缩是严格串行链，SIMD
无 lane 并行可开发；软流水已让 LLVM 把调度与关键路径重叠，搬向量
端口无增益空间。**portable_simd 的收益前提是“存在未开发的 lane
并行”**（AES 位切片、ChaCha 多块有，SHA-256 单流没有）。软件路径
天花板即标量串行链本身——更大增益只来自硬件指令（SHA-NI ~6×，
§5.1；SHA-512 的 VSHA512* 属 x86_64 后端排期素材）。实验代码在本地
stash，复述本节即可再推导。

### 5.8 rustls 0.23 / 0.24 双线握手基线（P0 记录，P3 补齐 0.24）

0.9/rustls 0.23 线在基线提交 `45c894e` 上保存：

```bash
cargo bench -p ferritls-interop --bench handshake -- --save-baseline rustls-023
```

0.10/rustls 0.24 线（P3，2026-11-21）用同名 bench ID、同机同工具链保存：

```bash
cargo bench -p ferritls-interop --bench handshake -- --save-baseline rustls-024
cargo bench -p ferritls-interop --bench records -- --save-baseline rustls-024-records
```

软件路径、同机 criterion 均值（0.24 握手驱动改为 sans-I/O 方向缓冲，
不含 0.23 `complete_io` 的管道/系统调用开销）：

| 用例 | 0.9 / rustls 0.23 | 0.10 / rustls 0.24 | 变化 |
|---|---|---|---|
| ferritls-x25519 | 973.22 µs | 954.66 µs | −1.9% |
| ferritls-x25519-mlkem768 | 1.1647 ms | 1.1430 ms | −1.9% |
| ferritls-p256 | 2.5783 ms | 2.5478 ms | −1.2% |
| ring-baseline-x25519 | 115.52 µs | 112.80 µs | −2.4% |

0.24 AES-NI 腿（`handshake_ni --quick`）：x25519 844.91 µs、p256
2.5193 ms（quick 档仅作冒烟，回归判定用默认档）。

记录层微基准（`records`，默认档，2026-11-21）：

| 套件 | 操作 | 1350 B | 16 KiB |
|---|---|---|---|
| AES-128-GCM | seal / open | 21.25 / 21.15 µs | 233.94 / 233.88 µs |
| ChaCha20-Poly1305 | seal / open | 1.66 / 1.66 µs | 16.92 / 16.89 µs |
| AES-128-CCM (M=16) | seal / open | 85.41 / 85.71 µs | 1.0436 / 1.0389 ms |
| AES-128-CCM_8 (M=8) | seal / open | 85.72 / 85.67 µs | 1.0451 / 1.0397 ms |

`tools/bench_matrix.py --quick` 三配置 × OpenSSL 复跑通过（腿 A 标量、
腿 B simd + simd+Ni；跨实现交叉自检 all green，OpenSSL 3.5.9）。

### 5.9 TLS 1.2 性能轮（2026-11-22，同机同会话 A/B）

M8.6 落地后的首轮 TLS 1.2 性能测量与优化。基线工具补齐：新增
`tls12`/`tls12_ni` 基准（记录层 6 代表套件 × 1350 B/16 KiB + 全握手
含 ring 基线；§1）。**基准有效性教训**：TLS 1.2 握手基准必须双侧
禁用会话恢复——session ID 在 ServerHello 内交付，默认缓存下第二次
迭代起测到的是恢复握手（无 ECDHE/签名，86 µs 假象 vs 真实 889 µs）；
TLS 1.3 的 ticket 在握手后交付、duplex 驱动先退出，故不受影响。
每案例 setup 断言协商版本/套件 + ping-pong。

基线画像（软件默认 simd，记录层）：GCM-128 60 MiB/s、ChaCha
763 MiB/s、**CCM-128 仅 15 MiB/s**（CBC-MAC 单块 AES 串行链 ~0.87 µs/块
是绝对瓶颈）；安装 Ni 后端后 GCM 达 1.7–2.1 GiB/s，但 **CCM/ChaCha
无后端覆盖、原速不变**——TLS 1.2 十套件中六个（CCM×4 + ChaCha×2）
吃不到硬件。全握手由软 ECDH/ECDSA 主导（ferritls × X25519 889 µs vs
ring 104 µs，~8.5×；Ni 仅加速记录/哈希 ~10%）。

#### 5.8.1 就地 AEAD API + 记录层重写（已采纳）

core 三类 AEAD 增 `seal_in_place`/`open_in_place`（Vec API 降为包装）；
TLS 1.3/1.2/QUIC 记录层全部改走就地：出站仅剩 OutboundChunks→记录
缓冲一次拷贝（rustls 出站 API 为借用切片，不可免），入站在借用
payload 内就地解密；TLS 1.2 EIV 解密经 `into_plain_message_range`
零回拷返回明文（rustls aws-lc-rs provider 同款）。CCM CBC-MAC 改
逐块直接吸收，删除整段明文的堆缓冲。每记录分配：seal 2→1、open 1→0。

| 用例（criterion 均值，before→after） | 变化 |
|---|---|
| tls12-records-ni gcm128/1350/seal | 738→658 ns（**−10.9%**） |
| tls12-records-ni gcm128/1350/open | 697→641 ns（−8.0%） |
| tls12-records-ni gcm256/1350/seal | 812→713 ns（**−12.3%**） |
| tls12-records-ni gcm128/16384/seal | 7.42→7.04 µs（−5.2%） |
| tls12-records-ni chacha/1350/seal | 1.68→1.61 µs（−4.0%） |
| tls12-records（软件）gcm128/16384 | −1.2…−1.6% |
| tls12-records（软件）chacha/1350 | −2.5…−3.9% |
| tls12-records（软件）ccm* | ±0.5%（噪声；瓶颈在单块 AES 链） |
| core aead（Vec API）全 16 用例 | ±1.5%（中性，包装无回归） |
| handshake / tls12-handshake 全用例 | ±0.9%（中性） |

常数时间形态不变：标签比较仍在 core（`ct::verify_tag`），失败 open
零化缓冲，ChaCha 仍先验后解密。向量套件 simd/标量/fips/Ni 四腿一行
不改全绿；新增 `*_in_place_api` 等价性测试（就地/Vec 逐字节一致 +
失败零化 + 参数校验面）。

#### 5.8.2 CCM AES-NI 后端（已采纳）

`ops::AeadCcmOps` 独立注册表（CCM 只需 AES-NI，不依赖 CLMUL，与
GCM 族可分别装配）；`Aes128CcmAny`/`Aes256CcmAny` 经
`installed_ccm()` 分发，参数校验与标签比较留在公开类型。kernel：
CBC-MAC 串行 AESENC 链（块间依赖不可并行）+ CTR 4 块交错（隐藏
轮延迟），密钥扩展复用 GCM 的 AESKEYGENASSIST 路径。`install()`
同时 KAT + 装配 GCM/CCM 两注册表（任一已占用整体拒绝）；CCM KAT =
core 自检同源固定答案（128/256 M=16）+ RFC 3610 §8 PV#1（M=8 带
AAD，覆盖截断）。

tls12-records-ni（安装后端，before→after；before 的 CCM 即软件
原速——此前无后端覆盖）：

| 用例 | before | after | 提升 |
|---|---|---|---|
| ccm128/1350/seal | 86.1 µs | 1.53 µs | **56×**（−98.2%） |
| ccm128/1350/open | 86.0 µs | 1.50 µs | 57× |
| ccm128/16384/seal | 1.04 ms | 16.98 µs | **61×**（−98.4%） |
| ccm128/16384/open | 1.04 ms | 16.98 µs | 61× |
| ccm256/1350/seal | 118.5 µs | 1.83 µs | **65×** |
| ccm256/16384/seal | 1.43 ms | 20.75 µs | **69×** |
| ccm128-8（M=8） | 86 µs / 1.04 ms | 1.50 µs / 17.2 µs | 57× / 61× |

CCM Ni 吞吐 ~840 MiB/s（1350 B）/ ~920 MiB/s（16 KiB）；约为
GCM Ni（2.1 GiB/s）的 1/2.3——CBC-MAC 串行链的算法下界（每块
~10 轮 AESENC 延迟），与 OpenSSL CCM 同量级。软件腿 CCM 不变
（分发 enum 每消息一次分支，中性）。正确性：GCM/CCM 各 2000 组
软/Ni 差分（全 M × nonce 7..=13 × 边界长度 × 双向交叉 open）+
安装 KAT；全向量套件四腿一行不改全绿。

aead_ni 同会话软/Ni 对照（token 直构，两路径同进程独立测）：
CCM-128 **65–69×**（Ni ~880–940 MiB/s）、CCM-256 **74–78×**
（Ni ~720–775 MiB/s）。tls12-handshake-ni 的 CCM-128 案例
868→812 µs（−6.5%，握手内 CCM 记录转硬件）；其余握手案例与
软件腿全用例中性（±1%）。

#### 5.8.3 余留候选（未排期，动手前先细化出口条件）

- **ChaCha20-Poly1305 硬件后端**：软件 simd 已 ~930 MiB/s（P2 通道），
  AVX2/AVX-512 intrinsic 后端预期 3–5×；非 TLS 1.2 特有（1.3/QUIC
  共享），需新 Ops trait + Poly1305 向量化，工作量大于 CCM 轮。
- **Ni GCM 的 CTR 交错**：现 kernel 逐块串行 AESENC（延迟受限，
  16 KiB ~2.1 GiB/s）；CCM kernel 的 4 块交错已验证形态，移植到
  GCM keystream 预期再 1.5–2×。
- **握手主差距 = ECDH/ECDSA 软件实现**（X25519 60 µs、P-256 ECDH
  470 µs、ECDSA sign/verify 487/572 µs；ring 全握手快 ~8.5×）。
  硬件加速属独立大轮（P-256 intrinsics/汇编与边界决策），不在本轮。

### 5.9 SM 性能轮（2026-12-02，同机同会话 A/B；Ryzen 9 7900X）

三项优化（正确性前提：全部 SM 向量/差分/双 oracle 一行不改且绿，
标量与 simd 双配置；常数时间声明见 ROADMAP 同日条目）：

1. **SM2 公钥点懒缓存**（`sign::sm2::SigningKey` 内 `OnceLock`）：
   ZA 每次签名都要公钥，缓存后签名稳态只剩 k·G 一次盲化标量乘。
   公钥是公开数据，缓存无 ct/零化顾虑；首次计算仍走盲化路径。
2. **SM3 消息扩展融合进主循环**（sha2.rs 软流水同款）：第 j 轮头部
   算 W\[j+16\]（j<52），省独立扩展趟。双 oracle
   （`fused_compress_matches_two_phase_reference`）守护。SM3 无 SIMD
   收益面（压缩轮串行链，同 SHA-2 §5.7 结论）。
3. **SM4 SIMD 字节并行 CTR 批**（`sm4.rs::ctr_simd`，`simd` feature）：
   每块 4 状态字拆 4 字节平面 `Simd<u8, L>`（L=32/16 按编译期
   AVX2/AVX-512 与基线两档；L=64 的 32 KiB 向量表占满 L1 反而回归，
   Zen4 实测），τ 保持 256 项掩码全扫描（ct 同标量），
   索引/S-box 预 splat 成公开常量向量表（内存操作数，免每项广播），
   4 独立累加器断 OR 依赖链；余块走标量。**配套修复**：
   `encrypt_block` 加 `#[inline(always)]`——独立符号的 τ 被 LLVM 降为
   cmp/cmov 形态（慢 5×），函数体增大后不再内联进 CTR 标量尾块，
   1350 B 记录曾因此回归 +68%（AVX2），强制内联后消除。

默认配置（SSE2 基线档，criterion，seal 侧；open 同幅）：

| 案例 | 前 | 后 | Δ |
|---|---|---|---|
| sm2-sign | 1.213 ms | 612 µs | **−49.5%** |
| sm2-verify | 722 µs | 719 µs | ~0（未动） |
| sm3-stream 16384 | 40.78 µs | 36.92 µs | −9.5% |
| hmac-sm3-1350 | 4.03 µs | 3.73 µs | −7.4% |
| hkdf-sm3-extract | 700 ns | 643 ns | −8.1% |
| sm4gcm-seal 1350 | 60.77 µs | 46.19 µs | −24.0% |
| sm4gcm-seal 16384 | 668.7 µs | 482.2 µs | −27.8% |
| sm4ccm-seal 1350 | 104.7 µs | 89.7 µs | −14.4% |
| sm4ccm-seal 16384 | 1.241 ms | 1.046 ms | −15.7% |

AVX2 档（`RUSTFLAGS="-C target-feature=+avx2"`，**同 ISA 对照**——
标量路径本身也吃 +avx2 收益，跨 ISA 比值的旧数字无效）：

| 案例 | 前（标量+avx2） | 后（SIMD 批+avx2） | Δ |
|---|---|---|---|
| sm4gcm-seal 1350 | 41.74 µs | 31.36 µs | −24.9% |
| sm4gcm-seal 16384 | 443.5 µs | 276.7 µs | **−37.6%** |
| sm4ccm-seal 1350 | 68.5 µs | 55.6 µs | −19.2% |
| sm4ccm-seal 16384 | 819.5 µs | 616.0 µs | −24.9% |

perf 工具（默认档）：SM3 373.7→435.9 MB/s；SM4-GCM 16 KiB
23.4→32.3 MB/s。AVX-512 档（+avx512f,+avx512vl，L=32）GCM 16 KiB
286.6 µs（对 avx2 标量基线 −35.4%）；L=64 曾实测 332.7 µs 反而更慢
（32 KiB 向量表占满 L1），故 AVX-512 亦取 32 通道。perf 的 SM4
单块案例已移除——inline(always) 使独立测量上下文形态漂移大，稳定
锚点为矩阵 sm4-ecb-16384（simd 603 µs vs openssl 77 µs，~7.8×）。
SM4 与 AES 软件位切片仍有量级差距（掩码全扫描的
固有成本）；位切片 SM4 S-box（GF(2^8) 塔域，多项式与 AES 不同）
是后续候选，属独立大轮（AGENTS §9 GF 折叠陷阱注记适用）。

**与 OpenSSL 单块差距（~7.8×）的根因已定位**（docs/SM.md §5.4，
`tools/derive_sm4_sbox.py` 可复现）：OpenSSL `crypto/sm4/sm4.c` 的轮
函数是**秘密字节下标的 T-table 查表**（非常数时间，源码自承仅
「some protection」）；本实现的 256 项掩码全扫描是 ct 纪律的固有
代价，**不得照搬查表**。差分谱判据证明 SM4 S-box 仿射等价于域逆元，
分解已用 CryptoMiniSat 求出（p=0x1F5，`tools/sm4_sbox_decomp.json`）。

#### 5.9.1 位切片代数 S-box 批路径（2026-12-02 第二轮，已采纳）

由分解生成 `bs_sbox_sm4`（输入仿射→x^254 逆元加法链→输出仿射，
p=0x1F5 折叠），落地 `sm4.rs::ctr_bitslice`（u64 标量档 + Simd<u64,L>
宽档，复用 aes.rs Plane 形态），替代 §5.9 第 3 项的字节并行掩码扫描
批路径。全 256 输入穷举 + 批量边界 oracle 守护，simd/标量双配置绿。

| 案例 | §5.9 扫描批 | 位切片批 | 对 pre-sm-opt 标量基线 |
|---|---|---|---|
| sm4gcm-seal 1350（默认） | 46.2 µs | 22.4 µs | **−63.2%** |
| sm4gcm-seal 16384（默认） | 482 µs | 222.5 µs | **−66.7%** |
| sm4ccm-seal 1350（默认） | 89.7 µs | 65.7 µs | −37.4% |
| sm4ccm-seal 16384（默认） | 1046 µs | 787 µs | −36.6% |
| sm4gcm-seal 16384（AVX2） | 276.7 µs | 151.6 µs | **−65.8%**（对 avx2 基线） |
| sm4gcm-seal 16384（AVX-512） | — | 127.7 µs | **−71.2%**（对 avx2 基线） |

GCM 16 KiB 默认档 ~73 MB/s、AVX2 ~108 MB/s、AVX-512 ~128 MB/s——
**批量 CTR 吞吐反超 OpenSSL 逐块 T-table**（位切片批处理摊销优于
每块查表）。CCM 余留差距在 CBC-MAC 串行单块链（仍 ct 扫描，位切片
单块浪费 lane）；孤立单块完全追平需塔域标量逆元或 GFNI/SM4-NI
硬件后端（后续候选）。求解器关键教训：域乘法器**电路编码**（小
clause）41 s 解出，单项式 relinearization（大 XOR clause）24 min
未结——见 docs/SM.md §5.4。

## 6. Windows（msys2/windows-gnu）本地注意

带 C 构建依赖的 dev-deps（criterion 0.8 → `alloca`）要求 ucrt64 在
PATH **最前**，否则 gcc 子进程混载 mingw64 DLL 静默崩溃（cc-rs 报
exit 1 无诊断）：`export PATH="/c/msys64/ucrt64/bin:$PATH"`。
已知环境交互：criterion alloca 扩展栈 + getrandom 组合下
`CtrDrbg::instantiate_from_os` 间歇 `EntropyFailed`（criterion 外
2 万次零失败，属基准环境问题）——因此只 bench `generate` 不 bench
实例化。

## 7. 新增基准的约定

1. 入口只走公开 API（与外部用户同一路径），不触碰内部函数。
2. 输入确定性（`pattern()` 风格伪随机填充），循环内不调 OS 熵；
   以 OS 熵为语义一部分的（DRBG generate）除外且须注释。
3. 按字节操作挂 `Throughput::Bytes`，单次操作挂 `Elements(1)`。
4. 单次 >1 ms 的操作调低 `sample_size`（如 RSA 组设 20）。
5. 新文件在 crate `Cargo.toml` 登记 `[[bench]] … harness = false`。
6. clippy `--all-targets -D warnings` 覆盖 benches，同样是硬门。
7. §1 清单表随新基准同步更新（AGENTS.md 规则 9 文档先行）。

## 8. 跨后端 × OpenSSL 矩阵（openssl_matrix / tools/bench_matrix.py）

回答基准体系的第三个问题：**ferritls 的三种部署配置离 OpenSSL——
当前这些原语的事实性能边界——还有多远**。ring 基线在握手层回答
「作为 rustls provider 是否可换」（§1 `handshake`）；本矩阵在原语层
回答「密码内核本身的绝对差距」，两者互补、不可互相替代（握手层的
openssl 对照是整栈对比而非 provider 对比，故不放进 `handshake`）。

### 8.1 三配置 × 每腿 openssl 锚点

| 列 | 构建/形态 | 对应下游场景 |
|---|---|---|
| ferritls-标量 | `--no-default-features --features tls12,sm` | MSRV 可复现构建 / 不设 `RUSTC_BOOTSTRAP`；TLS 1.2 代码参与编译 |
| ferritls-simd | 默认构建 + `--features sm` | 可移植默认路径（无边界外依赖） |
| ferritls-simd+Ni | 默认构建 + `install()`/`install_hash()` | x86_64 应用侧装硬件后端；未加速原语仍走 simd 软件路径（内含 SHA-256 的签名消息哈希亦走 Ni，故本列全量重测、不做「复制 simd」省略） |
| openssl | 系统 libcrypto（linux 门控 dev-dep） | 锚点 |

标量与 simd 是编译期 feature、无法同进程共存 → 分两条腿；simd 与
simd+Ni 用组间安装桥（`hash_ni` 同款）**同进程先后测**（AEAD 实例
保持构造时执行核心，SHA-256 压缩经注册表分发），直接可比。openssl
锚点**每腿都测**：跨腿比较只认「对本腿锚点的比值」——绝对值跨腿
（隔着一次 feature 全量重建）不可比，锚点比值可比（§3 纪律延伸）。

### 8.2 运行

```bash
python3 tools/bench_matrix.py              # 一键两腿 + Markdown 报告（默认档约 20 分钟）
python3 tools/bench_matrix.py --quick      # 冒烟档（采样缩短，统计强度降低）
python3 tools/bench_matrix.py --skip-run   # 只解析既有 criterion 数据再渲染
# 手动单腿（脚本内部即此两条）：
cargo bench -p ferritls-interop --bench openssl_matrix --no-default-features --features tls12,sm  # 腿 A
cargo bench -p ferritls-interop --bench openssl_matrix --features sm                             # 腿 B
```

数据落盘 `target/criterion/matrix-*`（脚本启动时清空该组，防陈旧数据
混入报告）；脚本解析 `estimates.json`——**criterion 0.8 的内部格式、
非官方 API**，格式漂移即显式报错。脚本用例清单与 bench 登记严格
同步（改 bench 必须同步 `tools/bench_matrix.py` 的 `CASES`）。

### 8.3 两侧公平性形态

- **AES-GCM / ChaCha20-Poly1305**：openssl 走 CipherCtx 复用形态
  （密钥编排一次摊销、每记录仅重设 IV）——与 ferritls 预展开密钥
  实例的 seal/open 路径同构；「IV-only 重设正确重置 GCM/Poly1305
  运行态」这一 EVP 语义由每次启动的交叉自检钉死。
- **CCM / HMAC / HKDF / 签名**：one-shot 形态（每次完整构建上下文），
  对 openssl 偏保守——openssl 侧 HMAC/HKDF 显著慢于 Ni 列时，先看
  形态差异再下结论。
- **CCM 的 EVP ctrl 顺序陷阱**（3.5.9 实测钉死，bench 源码注释同）：
  `SET_TAG` 必须先于 key init——provider 的 `setkey` 会把 tag 长度
  快照进 CCM128 内核上下文，晚置的 `SET_TAG` 只改 PROV 层 `m`、
  内核不变，`GET_TAG` 按 `len > 内核 m` 静默拒绝（ErrorStack 为空）。
  openssl crate 自带的 `encrypt_aead`/`decrypt_aead` 把 tag ctrl 放在
  key init 之后，对本版 provider 的 **CCM M=16 结构性不可用**，故
  矩阵直接走 `CipherCtx` 复刻正确序列（TLS 12 字节 nonce 亦需显式
  `SET_IVLEN`，默认 13）。

### 8.4 跨实现交叉自检

每次启动（linux）先于测量执行：相同密钥材料下 ferritls ↔ openssl 的
确定性输出**逐字节核对**（GCM-128/256 复用形态含连续两记录重置性、
CCM、ChaCha、SHA-256/512、HMAC、HKDF、RSA-PKCS1v15、Ed25519、
X25519 同对共享秘密；`sm` feature 下另含 SM3 与 SM4-ECB 16 KiB），
随机 nonce 原语（ECDSA、RSA-PSS）双向互验。
任何失败即 panic——基准失效不得静默（与 perf.rs 同一纪律），报告头
亦标注自检结果。

### 8.5 已知边界

- **ML-KEM 不在矩阵**：openssl crate（0.10.82）未暴露 encapsulate/
  decapsulate 绑定（上游 rust-openssl 尚未封装 EVP_PKEY_encapsulate），
  无法对称测量；绑定落地后再补。
- **SM 家族（`matrix-sm`，sm feature）**：sm3-stream 与 sm4-ecb-16384
  （SM4 裸块吞吐锚点，openssl 侧 sm4_ecb 无填充 one-shot）。
  **SM4-GCM/CCM 不在矩阵**（openssl crate 无绑定）；**SM2 签名/验证
  不在矩阵**（需 distid，rust-openssl 未暴露 EVP_PKEY_CTX_set1_id）；
  **SM2 ECDH 不在矩阵**（OpenSSL 3.x 的 SM2 keytype 不支持 EVP
  derive，实测 "operation not supported for this keytype"，
  GB/T 32918.3 交换未实现）。ferritls 侧 SM AEAD/签名/ECDH 数字见
  core aead/sign/ecdh 基准与 perf example（标量/simd 直接可比）。
- **SM 矩阵案例要求 libcrypto 含 SM4**：部分发行版构建裁剪了 SM4
  （实测本机系统 OpenSSL 3.5.9 无 `EVP_sm4_ecb` 符号，加载即失败）。
  此时以 `OPENSSL_DIR` 指向含 SM4 的构建（如仲裁用自编译 OpenSSL，
  docs/SM.md §5.1）重建 openssl-sys，并以 `LD_LIBRARY_PATH` 指向其
  库目录运行：`OPENSSL_DIR=/usr/local LD_LIBRARY_PATH=/usr/local/lib64
  python3 tools/bench_matrix.py`。CI 的 Ubuntu runner 系统 OpenSSL
  含 SM4，无需覆盖。
- openssl 数字按**被测机的 OpenSSL 运行库版本**解读——报告头打印
  链接库版本（注意 `openssl` CLI 与链接库版本可能不同）；跨机器/
  跨发行版绝对值无可比性，同机两配置的**锚点比值**才是有效结论。
- 自洽性提醒：未加速原语 simd vs simd+Ni 的 95% CI 不相交会被单独
  列出——良性解释是腿内测量顺序/热漂移（--quick 档尤甚），默认档
  复跑仍不相交才值得怀疑与安装桥的意外耦合。
- CI 只做编译冒烟（GitHub Actions 的 Ubuntu runner 预装 libssl-dev；
  CI 已不再运行 Windows/macOS 腿；openssl 依赖仍按
  `target_os = "linux"` 门控，这些平台无 openssl 列，bench 以空组
  降级）。

