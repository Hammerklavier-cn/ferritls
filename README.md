# ferritls

[English](README.md) | [简体中文](README.zh.md)

ferritls is a pure-Rust [rustls](https://github.com/rustls/rustls)
`CryptoProvider`: no C, no assembly, no `unsafe` in the cryptographic
core, organized as a FIPS 140-3 module boundary. It builds without a C
toolchain (unlike `aws-lc-rs`) and replaces the unmaintained
`rustls-rustcrypto`.

## Highlights

- **TLS 1.3**: AES-128/256-GCM, AES-128-CCM (and CCM_8),
  ChaCha20-Poly1305
- **TLS 1.2** (default `tls12` feature): ECDHE AEAD suites —
  AES-128/256-GCM, ChaCha20-Poly1305, AES-128/256-CCM (including CCM_8)
- **Key exchange**: X25519, P-256/384, ML-KEM-512/768/1024 (FIPS 203)
  and the X25519MLKEM768 hybrid
- **Certificate signatures**: ECDSA P-256/384, RSA-PSS / PKCS#1 v1.5,
  Ed25519
- **QUIC** packet protection (RFC 9001) for the GCM and ChaCha suites
- **Approved mode** (`fips` feature): NIST-approved algorithms only,
  SP 800-90A CTR-DRBG, power-on self-tests
- **ShangMi** (`sm` feature, default off): the RFC 8998 TLS 1.3 suites
  `TLS_SM4_GCM_SM3` / `TLS_SM4_CCM_SM3` with curveSM2 and sm2sig_sm3 —
  see [docs/SM.md](docs/SM.md)
- Optional **x86_64 hardware backend** (AES-NI / SHA-NI):
  [`ferritls-backend-x86_64`](https://crates.io/crates/ferritls-backend-x86_64),
  a separate crate registered at runtime, outside the FIPS boundary
- Tested against NIST/RFC/CAVP vectors, 2,300+ Wycheproof cases,
  rustls-ring cross-interop and continuous fuzzing

## Usage

```toml
[dependencies]
ferritls-rustls = "0.10"
```

```rust
// Once per process, before building any TLS config:
ferritls_rustls::default_provider().install_default()?;

// rustls now uses ferritls by default:
let config = rustls::ClientConfig::builder()
    .with_root_certificates(roots)
    .with_no_client_auth();
```

To avoid process-global state, pass the provider explicitly:

```rust
use std::sync::Arc;

let provider = Arc::new(ferritls_rustls::default_provider());
let config = rustls::ClientConfig::builder_with_provider(provider)
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
```

Server configuration, approved mode, QUIC and reqwest integration are
covered in the **[API documentation](https://docs.rs/ferritls-rustls)**.
With `sm` enabled, `default_provider()` is a mixed stack; a strict
RFC 8998-only profile is available as `sm_provider()`
([docs/SM.md](docs/SM.md)).

### Hardware backend (x86_64, optional)

```toml
[dependencies]
ferritls-backend-x86_64 = "0.10"
```

```rust
// Once per process, before constructing any key object (x86_64 only;
// elsewhere this crate is empty and the block compiles away):
#[cfg(target_arch = "x86_64")]
ferritls_backend_x86_64::install()?;
```

Probe/KAT failure modes, the `fips`-build refusal and performance
numbers: [`ferritls-backend-x86_64` README](crates/ferritls-backend-x86_64/README.md).

## Build requirements

The default `simd` feature uses the standard library's `core::simd`
(portable_simd). On stable toolchains it needs `RUSTC_BOOTSTRAP=1`
(this repository's `.cargo/config.toml` already sets it; nightly needs
nothing, and the requirement goes away once portable_simd stabilizes).
To opt out, disable default features — the scalar path is always kept:

```toml
ferritls-core = { version = "0.10", default-features = false }
```

`tls12` is an independent default feature; disabling default features
turns both off. To keep TLS 1.2 on the scalar path:

```toml
ferritls-rustls = { version = "0.10", default-features = false, features = ["tls12"] }
```

## Testing

```bash
cargo test --workspace                              # full suite (--all-features adds ring cross-interop)
cargo test -p ferritls-core --no-default-features   # scalar fallback
cargo test -p ferritls-core --features fips         # approved-mode gates
cargo test -p ferritls-core --features sm           # ShangMi primitives
```

The full matrix — TLS 1.2 legs, the AES-NI/SHA-NI re-run
(`FERRITLS_TEST_NI=1`), clippy — is in [AGENTS.md](AGENTS.md) §6.3.

## Benchmarks

```bash
cargo bench -p ferritls-core                         # primitives (aead/hash/ecdh/sign/drbg/kem)
cargo bench -p ferritls-interop --bench handshake    # TLS 1.3 handshake vs rustls-ring
cargo bench -p ferritls-backend-x86_64               # software vs Ni per record (x86_64)
```

`python3 tools/bench_matrix.py` compares the scalar, simd and
simd+hardware configurations against OpenSSL and prints a Markdown
report (`--quick` for a smoke run). Methodology, regression baselines
and platform notes: [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

## FIPS 140-3 status

ferritls is organized as a FIPS 140-3 cryptographic module boundary
(the `ferritls-core` crate); it is **not yet CMVP-validated**. Every
`fips()` hook returns `false`, and the `fips` feature means "runs in
the approved-algorithm mode", not a certification claim. In approved
mode the TLS 1.2 surface is GCM×4 + CCM M=16×2 (ChaCha20-Poly1305 and
CCM_8 stay default-only). Roadmap: [docs/FIPS.md](docs/FIPS.md).

## License

Apache-2.0 OR MIT ([LICENSE-APACHE](LICENSE-APACHE),
[LICENSE-MIT](LICENSE-MIT)). Contribution guidelines:
[AGENTS.md](AGENTS.md).
