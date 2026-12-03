# verify-sm2 fuzz seeds

Generated from `crates/ferritls-core/tests/vectors/sm/sm2_vectors.json`
case 0 (`d`, `k`) with an independent Python SM2 reference over the
fixed message `ferritls-sm2-fuzz`:

- `default.bin`: selector `0` (ID_DEFAULT), 65-byte SEC1 public key,
  DER signature;
- `tls13.bin`: selector `1` (ID_TLS13), same key/message, DER signature.

`tests/fuzz_seeds.rs::verify_sm2_seeds_parse_and_verify` asserts both
valid seeds verify; `fuzz/fuzz_targets/verify_sm2.rs` mutates them.
Provenance: docs/VECTOR-PROVENANCE.md.
