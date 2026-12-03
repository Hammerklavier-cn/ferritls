//! TLS 1.2 记录层 + 全握手基准（软件路径，M8.6）。
//!
//! 记录层经 `Tls12AeadAlgorithm` 公开面测 seal/open（GCM/ChaCha/CCM
//! 三形态 × 1350 B / 16 KiB）；握手与 TLS 1.3 `handshake` 同法
//! （duplex 管道，ring 基线对照）。测量面见 `support::tls12`。
//!
//! 本基准**不安装**硬件后端；AES-NI/SHA-NI 对照见 `tls12_ni`。
//! `tls12` feature 关闭时为空壳（标量腿以 `--features tls12` 驱动）。
//!
//! 运行：`cargo bench -p ferritls-interop --bench tls12`。

mod support;

#[cfg(feature = "tls12")]
mod bench {
    use criterion::{Criterion, criterion_group};

    use super::support::tls12::{bench_handshake, bench_records};

    fn bench_tls12(c: &mut Criterion) {
        bench_records(c, "tls12-records");
        bench_handshake(c, "tls12-handshake");
    }

    criterion_group!(benches, bench_tls12);

    pub fn run() {
        benches();
    }
}

#[cfg(not(feature = "tls12"))]
fn main() {}

#[cfg(feature = "tls12")]
fn main() {
    bench::run();
}
