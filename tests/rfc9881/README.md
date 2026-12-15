# RFC 9881 ML-DSA public keys and certificates

The example public keys of [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881) Appendix C.2, the
`SubjectPublicKeyInfo`s of the keys whose seed is `000102…1f` (Appendix C.1), which
`tests/jose_jwk.rs` runs. The example certificates of Appendix C.3 are in
`tests/vectors/rfc9881`.

- `ml_dsa_44.pem`, `ml_dsa_65.pem`, `ml_dsa_87.pem`: the RFC 7468 textual encodings, copied
  verbatim (indentation removed).
- `ml_dsa_44_jwk.json`: the `AKP` JWK (RFC 9964 §3) the ML-DSA-44 key becomes. Its `pub` is the
  `BIT STRING` contents of the ML-DSA-44 "pretty print" in Appendix C.2, the RFC's second rendering
  of the key, re-encoded from hex to base64url; it is not derived from the PEM.
- `../vectors/rfc9881/ml_dsa_44_certificate.pem`, `ml_dsa_65_certificate.pem` and
  `ml_dsa_87_certificate.pem`: the self-signed certificates of Appendix C.3 for those keys, copied
  verbatim (indentation removed). Each is a CA certificate of `O=IETF, CN=LAMPS WG`, valid from
  2020-02-03 to 2040-01-29, with the key usage `digitalSignature`, `keyCertSign` and `cRLSign`,
  signed with the key it certifies. `tests/x509/rfc9881.rs` runs them, and so does a unit test
  of `src/resolver/x509.rs`, which verifies their signatures with the algorithms the resolver
  hands `rustls-webpki`.

The keys are not part of the published crate (`include` in `Cargo.toml` lists `tests/vectors`
only). The certificates are, as a unit test of the crate reads them.
