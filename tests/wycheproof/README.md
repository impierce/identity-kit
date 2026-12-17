# Project Wycheproof ECDSA and ML-DSA test vectors

Copied unchanged from [C2SP/wycheproof](https://github.com/C2SP/wycheproof) `testvectors_v1/` at
commit `7a325932231bd7a724c791c8b0d65ea4d6d2f435`, under the Apache License 2.0 (`LICENSE`).

`tests/jose_ecdsa.rs` runs the ECDSA vectors against `jose::ecdsa_signature_from_der`:

- `ecdsa_secp256r1_sha256_test.json`: P-256 with SHA-256 (ES256).
- `ecdsa_secp256k1_sha256_test.json`: secp256k1 with SHA-256 (ES256K), a high `s` valid.
- `ecdsa_secp256k1_sha256_bitcoin_test.json`: the same with a high `s` invalid, as Bitcoin has it.

`tests/jose_ml_dsa.rs` runs the ML-DSA verification vectors against `jose::DefaultVerifier`,
which verifies a JWS (RFC 9964) and the signature of a certificate (RFC 9881, in
`resolver::X509Resolver`) with the same function:

- `mldsa_44_verify_test.json`: ML-DSA-44, 180 test cases.
- `mldsa_65_verify_test.json`: ML-DSA-65, 210 test cases.
- `mldsa_87_verify_test.json`: ML-DSA-87, 241 test cases.

Seven test cases of each file are signatures with a context string, two of them valid for a
verifier that is given the context. A JWS and a certificate are signed with the empty context
string (RFC 9964 §5, RFC 9881 §3), so none of these verifies here.

They are not part of the published crate (`include` in `Cargo.toml` lists `tests/vectors` only).
