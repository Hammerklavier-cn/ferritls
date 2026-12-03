//! TLS 1.2 记录层 + 全握手基准（AES-NI/SHA-NI 路径，M8.6）。
//!
//! 与 `tls12` 同一测量面（`support::tls12`），区别仅在启动时安装
//! `ferritls-backend-x86_64`——此后构造的执行核心走硬件路径。
//! 进程隔离说明同 `handshake_ni`：install 是进程级的，两个基准分属
//! 二进制，互不污染。
//!
//! 仅 x86_64 且 `tls12` feature 启用时有内容；CPU 不支持时打印提示
//! 并降级为软件路径（与 handshake_ni 同语义）。
//!
//! 运行：`cargo bench -p ferritls-interop --bench tls12_ni`。

mod support;

#[cfg(all(target_arch = "x86_64", feature = "tls12"))]
mod bench {
    use criterion::{Criterion, criterion_group};

    use super::support::tls12::{bench_handshake, bench_records};

    fn bench_tls12_ni(c: &mut Criterion) {
        match ferritls_backend_x86_64::install() {
            Ok(()) => {}
            Err(e) => eprintln!("aesni unavailable ({e:?}); AEAD stays software"),
        }
        match ferritls_backend_x86_64::install_hash() {
            Ok(()) => {}
            Err(e) => eprintln!("sha-ni unavailable ({e:?}); SHA stays software"),
        }

        bench_records(c, "tls12-records-ni");
        bench_handshake(c, "tls12-handshake-ni");
    }

    criterion_group!(benches, bench_tls12_ni);

    pub fn run() {
        benches();
    }
}

#[cfg(not(all(target_arch = "x86_64", feature = "tls12")))]
fn main() {}

#[cfg(all(target_arch = "x86_64", feature = "tls12"))]
fn main() {
    bench::run();
}
