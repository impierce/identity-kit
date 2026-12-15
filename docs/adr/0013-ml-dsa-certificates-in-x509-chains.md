# ADR 0013: ML-DSA certificates in an `x5c` chain are verified with the `ml-dsa` crate, behind `rustls-webpki`'s algorithm trait

- Status: accepted
- Date: 2026-12-15

## Context

ADR 0008 gave the path validation of an `x5c` chain to `rustls-webpki`, which "verifies with
`ring`, as `rustls` does here". `ring` has no ML-DSA. RFC 9881 puts ML-DSA in X.509: a key and
a signature are both named by `id-ml-dsa-44`, `id-ml-dsa-65` or `id-ml-dsa-87`. An issuer that
signs its tokens with ML-DSA (RFC 9964) has a certificate for that key, and certification
authorities start to sign with ML-DSA themselves. `X509Resolver` refused both: the key of the
leaf as one no JWS algorithm uses, a signature as an algorithm it does not have.

The `ml-dsa` feature already brings the `ml-dsa` crate, which verifies an ML-DSA JWS, and
`Jwk::from_spki_der` already reads an ML-DSA `SubjectPublicKeyInfo` by the rules of RFC 9881.

`rustls-webpki` does not fix its algorithms. `verify_for_usage` takes a list of
`rustls_pki_types::SignatureVerificationAlgorithm`, and for each certificate of a path picks the
ones whose `signature_alg_id` equals the certificate's `signatureAlgorithm` and whose
`public_key_alg_id` equals the algorithm identifier of the issuer's key, octet for octet. It
reads a certificate without regard to its algorithms. Its own ML-DSA algorithms come with
`aws-lc-rs`, a second cryptographic backend with a C library and build requirements of its own.

## Decision

1. **Three algorithms of this crate, next to `rustls-webpki`'s.** With `x509` and `ml-dsa`
   both on, `X509Resolver` passes `webpki::ALL_VERIFICATION_ALGS` and an implementation of
   `SignatureVerificationAlgorithm` for each ML-DSA parameter set. They verify with the `ml-dsa`
   crate, through the function that verifies an ML-DSA JWS. Path building and every other check
   stay `rustls-webpki`'s, and no second backend is added. A path may mix ML-DSA with the other
   algorithms in either direction, since each certificate is verified on its own.

2. **RFC 9881 and nothing beside it.** A signature is pure ML-DSA over the DER-encoded
   `TBSCertificate` with the empty context string (§3). The algorithm identifier of the
   signature and of the key is the OID alone: "The contents of the parameters component for
   each algorithm MUST be absent" (§2). The octet comparison of `rustls-webpki` enforces it,
   as it enforces that a signature of one parameter set verifies under a key of that set only.
   HashML-DSA, which "MUST NOT be used" (§8.3), has identifiers of its own that no algorithm
   here declares. A key is the `pkEncode` of its parameter set (§4); one of another length
   verifies nothing and is no key of a leaf.

3. **The key of an ML-DSA leaf is an `AKP` JWK** whose `alg` is the parameter set the OID
   names, read by `Jwk::from_spki_der`. `DefaultVerifier` verifies the token with it, and an
   `alg` header of another parameter set does not verify under it (RFC 9964 §5).

4. **The key usage rule of RFC 9881 §5, where a key is used.** An ML-DSA key "cannot be used
   to establish keys or encrypt data, so the keyUsage extension MUST NOT have any of"
   `keyEncipherment`, `dataEncipherment`, `keyAgreement`, `encipherOnly` and `decipherOnly`. A
   certificate that has one is refused for the use the path makes of its key: a leaf with
   `X509Error::KeyUsage`, an intermediate as a certificate that issues nothing, a trust anchor
   with `X509Error::TrustAnchorNotCa` when the resolver is built. The section's other rule, at
   least one of `digitalSignature`, `nonRepudiation`, `keyCertSign` and `cRLSign`, follows from
   the checks of ADR 0008, which ask a leaf for one of the first two and a CA for the third.
   No error variant is added: the existing ones name the certificate and what it may not do.
   A certificate of the chain that is in no path is not checked, as for `keyCertSign`.

5. **Without `ml-dsa`, nothing changes.** An ML-DSA signature is an unsupported algorithm
   and an ML-DSA leaf key an unsupported key, as before, and the rule of §5 is not applied,
   since no key is used as an ML-DSA key.

## Consequences

- `x509` gains no dependency. With `ml-dsa`, ML-DSA verification of certificates runs in the
  `ml-dsa` crate; `ring` still verifies every other algorithm.
- A build whose dependency graph enables `aws-lc-rs` in `rustls-webpki` may find ML-DSA
  algorithms in `ALL_VERIFICATION_ALGS` too. Both verify the same signatures, and
  `rustls-webpki` takes the first that matches.
- An ML-DSA certificate is several kilobytes long (the ML-DSA-87 example of RFC 9881 is 7479
  bytes), and so is its `x5c` entry. The limit of 10 certificates stays.
- Composite and hybrid certificates, with an ML-DSA and a classic key or signature in one
  certificate, are not read: their identifiers name no algorithm here.
- The tests verify the example certificates of RFC 9881 Appendix C.3 under their own keys, run
  the six `rfc9881::` testcases of x509-limbo, and issue chains with the keys of RFC 9881, RFC
  7515 and RFC 8037 for what neither has an example of: mixed paths, and what RFC 9881 forbids.
