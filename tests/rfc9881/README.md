# RFC 9881 ML-DSA public keys

The example public keys of [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881) Appendix C.2, the
`SubjectPublicKeyInfo`s of the keys whose seed is `000102…1f` (Appendix C.1). `tests/jose_jwk.rs`
runs them.

- `ml_dsa_44.pem`, `ml_dsa_65.pem`, `ml_dsa_87.pem`: the RFC 7468 textual encodings, copied
  verbatim (indentation removed).
- `ml_dsa_44_jwk.json`: the `AKP` JWK (RFC 9964 §3) the ML-DSA-44 key becomes. Its `pub` is the
  `BIT STRING` contents of the ML-DSA-44 "pretty print" in Appendix C.2, the RFC's second rendering
  of the key, re-encoded from hex to base64url; it is not derived from the PEM.

They are not part of the published crate (`include` in `Cargo.toml` lists `tests/vectors` only).
