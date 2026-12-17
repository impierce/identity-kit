# ADR 0015: `X509Resolver` pins end-entity certificates, which validate without a path and although self-signed

- Status: accepted
- Date: 2026-12-17

## Context

`X509Resolver` trusts an `x5c` chain only through a trust anchor, a CA certificate, and
refuses a self-signed leaf: ADR 0008 §3 takes HAIP's "The X.509 certificate signing the
request MUST NOT be self-signed" for every chain, "not as an option", because relaxing a rule
later is compatible where tightening one is not.

Two kinds of party have no CA to be trusted through:

- A Verifier that signs its requests with one self-signed certificate. OpenID4VP 1.0 §5.9.3
  identifies it as `x509_hash:<hash>`, the SHA-256 hash of that certificate, and asks the
  Wallet to "validate the signature and the trust chain of the X.509 leaf certificate".
  Interoperability test beds sign this way. HAIP 1.0 mandates `x509_hash` for signed requests
  and forbids a self-signed signing certificate there, so such a Verifier does not follow
  HAIP, but a Wallet still has to talk to it.
- An Issuer or Verifier that sends one leaf in `x5c` and does not publish the CA that issued
  it.

An application could only compare the leaf with a certificate it knows and verify the
signature itself, repeating what the resolver does: parse the chain, check the key, the key
usage and the validity period, and hand the key to the validator (#197).

## Decision

1. **Pins are certificates the application gives `X509Resolver`, beside its trust anchors.**
   `with_pinned` (DER) and `with_pinned_pem` add them to a resolver, with or without
   anchors. A chain whose leaf is a pinned certificate, octet for octet, validates without a
   path to a trust anchor and without the rule on self-signed leaves. The chain still has at
   most 10 certificates that each read as one; the leaf must be within its validity period at
   the validation time; the certificates after it play no part. The issuer path has no
   intermediate CA and the pinned certificate as its trust anchor, so the check that several
   signatures of one SD-JWT share an issuer path (ADR 0014) holds for pins as it does for
   anchors. Every other chain is validated as before, and a resolver without pins behaves as
   it did.

   Not a resolver of its own: `CompositeKeyResolver` takes the first answer other than
   `Unsupported`, an error included, so an `X509Resolver` tried first answers a pinned leaf
   with its path error and the pin resolver is never asked, while a pin resolver tried first
   must answer `Unsupported` for every other chain. `IssuerPolicy::with_chains` takes one
   resolver per Issuer, and the checks a pin still needs are the resolver's own.

2. **A pin is the certificate, not its hash.** A certificate is checked when it is pinned,
   as a trust anchor is: one that does not parse, a CA certificate (whose key issues
   certificates, and which is a trust anchor if anything), one whose `keyUsage` does not
   allow signing a token, or one whose key is of a kind no token is verified with, or does
   not decode as the key of a chain's first certificate does, is refused, and with it the
   whole call (`PinnedCa`, `PinnedKeyUsage`, `PinnedKey`). Decoding a P-256 key checks that
   its point lies on the curve; a P-384 point is checked for its form only, as in a chain,
   since the crate has no P-384 arithmetic, and one off the curve verifies no signature. A
   hash can only be checked once a token arrives. Comparing octets is as strong as comparing SHA-256 hashes, and an
   application that holds a hash compares it with `X509Certificate::sha256_thumbprint`. The
   hash of an `x509_hash` client identifier is the Verifier's claim about its own
   certificate, not a reason to trust it: what to pin comes from the application's own list.
   A pin by hash can be added later without breaking anything; taking one out could not be.

3. **The rule on self-signed leaves does not apply to a pinned leaf.** The rule keeps a
   certificate from being trusted because the token carries it; a pin is trusted because
   the application configured that exact certificate, as an anchor is. This amends ADR 0008
   §3 for pinned leaves only. A pinned leaf under an unpublished CA does not conflict with
   HAIP; a pinned self-signed leaf does, and the `X509Resolver` documentation says that a
   deployment that follows HAIP pins none. No separate switch: pinning one exact certificate
   is already explicit.

4. **A pin's scope is its resolver's.** A pin applies to every token the resolver that holds
   it validates. To hold a pin to one Issuer, an application gives that Issuer's entry in an
   `IssuerPolicy` (ADR 0010) its own resolver, as it does with trust anchors.

## Consequences

- A pin vouches for nothing but itself. A renewed certificate is pinned again, and an
  application that pins revokes by removing the pin; the resolver checks no revocation, as
  for chains.
- `X509Error` gains `PinnedCa`, `PinnedKeyUsage` and `PinnedKey`. It is `#[non_exhaustive]`,
  so the change is additive. A pinned leaf outside its validity period is `PathValidation`
  with `CertNotValidYet` or `CertExpired`, as a leaf of a chain is.
- Checking a chain whose leaf is pinned skips `rustls-webpki`. The checks it keeps are the
  resolver's: the chain's length and parsing, the validity period, and, when the pin was
  made, the key usage and the key.
- The tests pin a self-signed leaf issued with the key of RFC 7515 Appendix A.3 (no
  specification publishes a self-signed end-entity certificate) and the leaf of x509-limbo's
  signer chain, refuse pins with x509-limbo's `rfc5280::leaf-ku-keycertsign` and
  `webpki::forbidden-weak-rsa-in-leaf` leaves, validate a request object signed as an
  `x509_hash` Verifier signs one, and hold a pin to one Issuer through an `IssuerPolicy`.
