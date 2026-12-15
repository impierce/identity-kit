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

The resolver passed `webpki::ALL_VERIFICATION_ALGS`, which holds the algorithms of every
backend `rustls-webpki` is built with. Cargo builds a crate once, with the features all its
dependents ask for, so the list was `ring`'s only as long as no other crate of the application
enabled `aws-lc-rs` in `rustls-webpki`. With that backend the list also holds ECDSA on P-521,
which ADR 0008 has as refused, and ML-DSA algorithms that know nothing of the `ml-dsa` feature
or of the key usage rule below.

`rustls-webpki` does not read `keyUsage`; the resolver does, with `x509-cert`, whose decoder
ignores the unused bits of the BIT STRING and the bits after the nine RFC 5280 defines.

## Decision

1. **Three algorithms of this crate, next to named ones of `rustls-webpki`.** With `x509` and
   `ml-dsa` both on, `X509Resolver` passes an implementation of
   `SignatureVerificationAlgorithm` for each ML-DSA parameter set. They verify with the `ml-dsa`
   crate, through the function that verifies an ML-DSA JWS. Path building and every other check
   stay `rustls-webpki`'s, and no second backend is added. A path may mix ML-DSA with the other
   algorithms in either direction, since each certificate is verified on its own.

   The other algorithms are named one by one, from `webpki::ring`: ECDSA on P-256 or P-384
   with SHA-256 or SHA-384, Ed25519, and RSA from 2048 bits with PKCS #1 v1.5 or PSS and
   SHA-256, SHA-384 or SHA-512. They are the ones `ALL_VERIFICATION_ALGS` holds in a build with
   `ring` alone, so such a build accepts what it did. The set no longer depends on the
   `rustls-webpki` backends a build enables, which amends ADR 0008 §2: P-521 is refused
   because the resolver does not name it, not because `ring` lacks it. A test compares the
   algorithm identifiers of the list with the ones written here.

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
   with `X509Error::TrustAnchorKeyUsage` when the resolver is built. That variant is new
   (`X509Error` is `non_exhaustive`): the anchor is a CA certificate, so
   `TrustAnchorNotCa` would name the wrong cause to whoever maintains the trust list. The
   section's other rule, at least one of `digitalSignature`, `nonRepudiation`, `keyCertSign`
   and `cRLSign`, follows from the checks of ADR 0008, which ask a leaf for one of the first
   two and a CA for the third. A certificate of the chain that is in no path is not checked,
   as for `keyCertSign`.

5. **A `keyUsage` is read as DER, whatever the key.** Every key usage check reads single
   bits, the rule of §5 five of them, so two readers must not find different bits in one
   extension. A `keyUsage` whose BIT STRING has a bit set among its unused bits (X.690
   §11.2.1 has them zero) does not read: the decoder here ignores such a bit, another one
   takes it as asserted. Nor does one with a bit set after `decipherOnly`, the last of the
   nine bits RFC 5280 §4.2.1.3 defines: it asserts a usage nothing here can judge, and of
   those bits the decoder ignored seven and refused the rest. Trailing zero bits, which DER
   removes from a named bit list (X.690 §11.2.2), say the same to every reader and stay
   accepted. The certificate is `X509Error::InvalidCertificate`, in a chain, as a trust
   anchor and for `X509Certificate::from_der`.

6. **Without `ml-dsa`, ML-DSA stays refused.** An ML-DSA signature is an unsupported
   algorithm and an ML-DSA leaf key an unsupported key, as before, whatever backend the build
   enables in `rustls-webpki`, and the rule of §5 is not applied, since no key is used as an
   ML-DSA key. Decisions 1 and 5 hold without the feature too.

## Consequences

- `x509` gains no dependency. With `ml-dsa`, ML-DSA verification of certificates runs in the
  `ml-dsa` crate; `ring` still verifies every other algorithm.
- A build with `ring` alone in `rustls-webpki` accepts the signature algorithms it did. A
  build whose dependency graph enables `aws-lc-rs` there no longer accepts that backend's
  further algorithms in an `x5c` chain: ECDSA on P-521, ECDSA with SHA-512, and ML-DSA
  without the `ml-dsa` feature. A new algorithm of `rustls-webpki` is accepted once it is
  named here.
- Existing trust lists and certificates, three changes:
  - With `x509` and `ml-dsa`, a trust anchor with an ML-DSA key and a key usage RFC 9881 §5
    forbids makes `X509Resolver::new` and `from_pem` fail with `TrustAnchorKeyUsage`. Before,
    the resolver was built, and no chain validated under that anchor with `ring` alone. One
    such certificate refuses the whole list, as one that is not a CA certificate does.
  - A certificate whose `keyUsage` is not read by decision 5 was read before, by its other
    bits. It is now `InvalidCertificate`, with or without `ml-dsa`: as a trust anchor it
    refuses the list, in a chain it refuses the chain, also when it is in no path.
  - An application that matches on `TrustAnchorNotCa` to report a trust list sees the new
    variant for an ML-DSA anchor with a forbidden usage.
- An ML-DSA certificate is several kilobytes long (the ML-DSA-87 example of RFC 9881 is 7479
  bytes), and so is its `x5c` entry. The limit of 10 certificates stays.
- Composite and hybrid certificates, with an ML-DSA and a classic key or signature in one
  certificate, are not read: their identifiers name no algorithm here.
- The tests verify the example certificates of RFC 9881 Appendix C.3 under their own keys,
  with `DefaultVerifier` and with the algorithms handed to `rustls-webpki`, run the six
  `rfc9881::` testcases of x509-limbo and the ML-DSA verification vectors of Project
  Wycheproof, and issue chains with the keys of RFC 9881, RFC 7515 and RFC 8037 for what none
  has an example of: mixed paths, what RFC 9881 forbids, and each of the 512 key usages. The
  `x509` fuzz target trusts three ML-DSA roots next to its ECDSA one.
