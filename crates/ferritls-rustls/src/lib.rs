//! # ferritls-rustls
//!
//! A [rustls](https://docs.rs/rustls) 0.24 `CryptoProvider` backed by
//! [`ferritls_core`]: a pure-Rust cryptographic core with no C, no
//! assembly and no `unsafe` code, organized as a FIPS 140-3 module
//! boundary. (The `0.9.x` line of this crate targets rustls 0.23.)
//!
//! This crate sits **outside** the FIPS boundary: it only assembles
//! rustls traits from core primitives and contains no cryptography
//! itself, which isolates rustls version churn to this layer.
//!
//! ## Getting started
//!
//! rustls 0.24 requires an explicit provider; there is no process-global
//! default and therefore no `install_default()`:
//!
//! ```no_run
//! use std::sync::Arc;
//!
//! let provider = Arc::new(ferritls_rustls::default_provider());
//!
//! let client_config = rustls::ClientConfig::builder(provider)
//!     .with_root_certificates(rustls::RootCertStore::empty())
//!     .with_no_client_auth()
//!     .expect("valid client configuration");
//! ```
//!
//! Server side (certificate chain and private key loaded from your own
//! storage; PKCS#8 / SEC1 DER and PEM via `rustls::pki_types`):
//!
//! ```no_run
//! # use std::sync::Arc;
//! # fn example(
//! #     certs: Vec<rustls::pki_types::CertificateDer<'static>>,
//! #     key: rustls::pki_types::PrivateKeyDer<'static>,
//! # ) {
//! let provider = Arc::new(ferritls_rustls::default_provider());
//! let identity = Arc::new(
//!     rustls::crypto::Identity::from_cert_chain(certs)
//!         .expect("non-empty certificate chain"),
//! );
//!
//! let server_config = rustls::ServerConfig::builder(provider)
//!     .with_no_client_auth()
//!     .with_single_cert(identity, key)
//!     .expect("valid server certificate chain");
//! # }
//! ```
//!
//! Signing keys are loaded through the provider's `key_provider`; the
//! supported private-key formats are ECDSA (SEC1/PKCS#8), RSA (PKCS#8)
//! and Ed25519 (PKCS#8).
//!
//! ## Capabilities
//!
//! **Cipher suites (TLS 1.3)** — order equals preference:
//!
//! | Suite | Default mode | Approved mode | QUIC |
//! |---|---|---|---|
//! | `TLS_AES_128_GCM_SHA256` | yes | yes | yes |
//! | `TLS_AES_256_GCM_SHA384` | yes | yes | yes |
//! | `TLS_CHACHA20_POLY1305_SHA256` | yes | no (not NIST-approved) | yes |
//! | `TLS_AES_128_CCM_SHA256` | yes | yes | no |
//! | `TLS_AES_128_CCM_8_SHA256` | yes | no (8-byte tag outside SP 800-52r2) | no |
//!
//! **Key exchange groups**: X25519, secp256r1, secp384r1, the
//! X25519MLKEM768 hybrid (0x11EC, draft-ietf-tls-ecdhe-mlkem) and the
//! pure ML-KEM groups MLKEM512/768/1024 (0x0200–0x0202,
//! draft-ietf-tls-mlkem-key-agreement). Approved mode offers the
//! SP 800-52r2 approved subset (P-256/384 + X25519MLKEM768 + ML-KEM).
//!
//! **Signature verification**: ECDSA P-256/384 (SHA-256/384/512),
//! RSA-PSS and RSA PKCS#1 v1.5 (SHA-256/384/512), Ed25519 (default
//! mode only — EdDSA is not a FIPS-approved signature algorithm).
//!
//! **ShangMi / RFC 8998 (`sm` feature, default off)** — the `sm`
//! module adds `TLS_SM4_GCM_SM3` (0x00C6) and `TLS_SM4_CCM_SM3`
//! (0x00C7) to the default provider, with the curveSM2 group
//! (0x0029) and the sm2sig_sm3 scheme (0x0708). TLS 1.3 only; never
//! in approved mode (double-gated `cfg(all(sm, not(fips)))`);
//! `extract_keys` always errors (no SM4 traffic-secrets variant) and
//! `quic: None`. `Sm2SigSm3` dispatches the RFC 8998 certificate ID vs
//! handshake ID by message shape (TBS `0x30` vs 64×`0x20`). The default
//! provider is a mixed stack: for a strict RFC 8998-only profile
//! (SM suites + curveSM2 + SM2 authentication) use `sm_provider()`.
//! See `docs/SM.md` for details and arbitration setup.
//!
//! **TLS 1.2 suites (`tls12` feature, default)** — [`tls12`] provides
//! ten ECDHE AEAD suites (AES-GCM×4, ChaCha20-Poly1305×2, AES-CCM×4;
//! approved subset = GCM×4 + CCM M=16×2) together with the TLS 1.2
//! record layer and PRF. Both bundled providers append these after the
//! TLS 1.3 suites when the feature is enabled.
//!
//! ## Approved ("FIPS") mode
//!
//! [`fips_mode_provider()`] returns a provider restricted to
//! NIST-approved algorithms: AES-GCM/CCM suites, P-256/384 + ML-KEM key
//! exchange, ECDSA/RSA verification, an SP 800-90A CTR-DRBG random
//! source (reseeded with OS entropy on every generate) and power-on
//! self-test KATs. The same restriction is available at compile time
//! via the `fips` cargo feature.
//!
//! ```no_run
//! let provider = ferritls_rustls::fips_mode_provider();
//! ```
//!
//! **`fips()` semantics (important)**: ferritls is **not yet
//! CMVP-validated**, so every `fips()` hook on this provider returns
//! `pki_types::FipsStatus::Unvalidated`. [`fips_mode_provider()`] means
//! "runs in the approved algorithm mode", not a certification claim.
//! Once validation lands, a separate `fips-validated` feature on a locked
//! source snapshot will return `FipsStatus::Certified` (see
//! `docs/FIPS.md`, phase C).
//!
//! ## QUIC
//!
//! The AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305 suites implement
//! `rustls::quic::Algorithm` (RFC 9001 packet protection: packet keys,
//! header protection and multipath `path_id`), so they can be used
//! with QUIC stacks such as quinn:
//!
//! ```no_run
//! let provider = std::sync::Arc::new(ferritls_rustls::default_provider());
//! let mut config = rustls::ClientConfig::builder(provider)
//!     .with_root_certificates(rustls::RootCertStore::empty())
//!     .with_no_client_auth()
//!     .expect("valid client configuration");
//! config.alpn_protocols = vec![b"h3".to_vec().into()];
//! // Feed `config` to your QUIC stack (e.g. quinn::crypto::rustls).
//! ```
//!
//! The CCM suites report `quic: None` (RFC 9001 §5.1 mandates AES-GCM
//! as the baseline; rustls has no CCM traffic-secrets variant either).
//!
//! ## Using with reqwest
//!
//! reqwest 0.12 and 0.13 currently depend on `rustls ^0.23`, so they
//! **cannot** use this 0.11 / rustls 0.24 provider. Use the 0.9.x line
//! of `ferritls-rustls` with reqwest until reqwest moves to rustls 0.24.
//! For direct rustls use, build a `ClientConfig` explicitly as shown
//! above; there is no process-global provider to install.
//!
//! ## Build requirements (`simd` default feature)
//!
//! The default `simd` feature of `ferritls-core` uses the standard
//! library's `core::simd` (portable_simd) for explicit vectorization of
//! the AES and ChaCha20 hot paths. It is safe code from `std` (no new
//! dependencies), but on the **stable toolchain** it requires the
//! `RUSTC_BOOTSTRAP=1` environment variable to compile the feature gate:
//!
//! ```bash
//! export RUSTC_BOOTSTRAP=1                                     # (a) keep simd
//! # or, in your Cargo.toml:                                    # (b) scalar fallback
//! # ferritls-core = { version = "0.9", default-features = false }
//! ```
//!
//! Vector width follows the compile target (SSE2/NEON baseline; build
//! with `RUSTFLAGS="-C target-feature=+avx2"` or `-C target-cpu=native`
//! to widen to AVX2/AVX-512). Nightly toolchains need no variable, and
//! the requirement disappears once portable_simd stabilizes.
//!
//! ## Hardware acceleration (optional)
//!
//! [`ferritls-backend-x86_64`](https://docs.rs/ferritls-backend-x86_64)
//! is a separate, out-of-boundary crate (x86_64 only) providing AES-NI +
//! CLMUL whole-message AES-GCM kernels and SHA-NI SHA-256, with runtime
//! CPU detection and install-time KATs. It is opt-in from the
//! application side via `ferritls_core::ops::install()`; nothing changes
//! if it is not installed, and approved mode always stays on the
//! software path.
//!
//! ## Crate layout
//!
//! | Module | Contents |
//! |---|---|
//! | [`provider`] | [`default_provider`] / `sm_provider` / [`fips_mode_provider`] assembly |
//! | [`cipher`] | TLS 1.3 suite adapters (AEAD, hash, HKDF, QUIC wiring) |
//! | [`kx`] | `SupportedKxGroup` adapters (ECDH, ML-KEM, hybrid) |
//! | [`verify`] | webpki signature-verification algorithms |
//! | [`sign`] | `SigningKey`/`Signer` adapters and the rustls key provider |
//! | `sm` | RFC 8998 ShangMi suites (`sm` feature, default off) |
//! | [`random`] | `SecureRandom` implementations (OS entropy / CTR-DRBG) |
//! | [`ticketer`] | stateless session-ticket factory (AES-256-GCM + rotation) |
//! | [`quic`] | `rustls::quic::Algorithm` packet/header protection |
//! | [`tls12`] | TLS 1.2 suite adapters (`tls12` feature) |

#![forbid(unsafe_code)]

pub mod cipher;
pub mod kx;
pub mod provider;
pub mod quic;
pub mod random;
pub mod sign;
#[cfg(feature = "sm")]
pub mod sm;
pub mod ticketer;
#[cfg(feature = "tls12")]
pub mod tls12;
pub mod verify;

#[cfg(all(feature = "sm", not(feature = "fips")))]
pub use provider::sm_provider;
pub use provider::{default_provider, fips_mode_provider};
