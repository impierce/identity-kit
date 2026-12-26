# ADR 0016: mdoc is implemented in the crate, with the CBOR and COSE it needs

- Status: accepted
- Date: 2026-12-26

## Context

OpenID4VCI and OpenID4VP have two credential formats that the High Assurance Interoperability
Profile (HAIP) uses: `dc+sd-jwt`, which `sd_jwt_vc` covers, and `mso_mdoc`, the mobile document of
ISO/IEC 18013-5. Mobile driving licences exist as mdocs alone.

An mdoc is CBOR (RFC 8949) signed with COSE (RFC 9052). [`DESIGN.md`](../DESIGN.md) had JWT, JWS,
JWE and SD-JWT only, and no binary format.

Rust has mdoc libraries. The maintainer decided against depending on one, as ADR 0005 did for
SD-JWT. An mdoc uses little of CBOR and COSE: one data item type, one signature structure with two
header parameters, and one key structure with two curves.

## Decision

1. **`mdoc` is a module of the upper layer behind the feature `mdoc`**, off by default. It reads and
   writes `IssuerSigned` and `DeviceResponse`, issues (`MdocBuilder`), presents (`select`,
   `Document::sign`) and validates (`MdocValidator`). It takes keys and trust from what the crate
   has: `Signer` with `x5c`, `KeyResolver` with `KeyReference::X509Chain`, `JwsVerifier`,
   `StatusCheck`.
2. **No new dependency.** CBOR is `mdoc::cbor`, public because element values and the session
   transcript of a protocol are CBOR. COSE is private but for `CoseSign1`, which a caller reads.
   Neither is a general implementation.
3. **CBOR is read strictly where leniency misleads.** A map key given twice, trailing bytes and
   nesting beyond 32 levels are refused. Well-formed encodings that are merely unusual (indefinite
   lengths, integers longer than need be) are read, since ISO/IEC 18013-5 issuers may write them.
4. **Digests and signatures cover the bytes received.** `IssuerSignedItem`, the Mobile Security
   Object, protected headers and `DeviceNameSpaces` keep their encoding; nothing is verified over a
   re-encoding of them. Only the head of tag 24 and of the byte string around an embedded item is
   written anew, in the shortest form. An item whose digest was made over a longer head is refused.
5. **The issuer is its certificate.** An mdoc names no other issuer. The certificate of a mobile
   driving licence needs the extended key usage `1.0.18013.5.1.2`, so that no other certificate of a
   trusted CA issues one. Other document types may define their own; the options name it, and
   without one none is required.
6. **Algorithms are ES256, ES384 and EdDSA** and their fully-specified identifiers (RFC 9864),
   among those of ISO/IEC 18013-5. ES384 needs a `JwsVerifier` that has it. Device keys are P-256
   and Ed25519.
7. **`deviceMac` is refused.** It needs a key agreement with a reader key, which only transport in
   proximity and the encrypted flows of ISO/IEC 18013-7 have. HAIP requires verifiers to accept
   `deviceSignature`.
8. **The session transcript is an input.** Its handover belongs to the protocol, so OpenID4VP's is
   built in `openid4vc` (principle 8 of the design).
9. **A status goes to the `StatusCheck` as the `status` claim of a JWT does.** The members are the
   same (Token Status List §6.3). `StatusListCheck` fetches the JWT form of a list. A list offered
   in CWT form alone fails the check, and with it the validation: a status is never passed over
   unless the `StatusPolicy` says so.
10. **Claims become JSON by RFC 8949 §6.1**: a byte string is base64url without padding, a date is
    its text.

## Consequences

- Interoperability bugs in CBOR and COSE are ours to fix. The examples of RFC 8949 Appendix A and
  F, the `DeviceResponse` of ISO/IEC 18013-5 Annex D and a fuzz target cover them.
- The Annex D example authenticates the device with a MAC and does not include the root
  certificate. Its issuer signature and digests are tested against the specification; the device
  signature is tested against presentations made here.
- Left for later: status lists in CWT form and identifier lists, `deviceMac`, reader requests, the
  certificate profile of ISO/IEC 18013-5 Annex B beyond the extended key usage.
