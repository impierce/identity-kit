# ADR 0013: JWS JSON Serialization for SD-JWTs with several signatures

- Status: accepted
- Date: 2026-12-15

## Context

A compact JWS has one signature in one algorithm. An issuer moving to post-quantum signatures
(ML-DSA, RFC 9964) has verifiers that accept only a classic algorithm, verifiers that accept only
ML-DSA and verifiers that want both to hold. Issuing one credential per algorithm leaves the
holder with several credentials for one set of claims, and a verifier cannot ask for both
signatures over the same payload.

RFC 7515 §7.2 defines the JWS JSON Serialization: one payload under several signatures, each with
a protected header of its own, in a general and a flattened syntax. RFC 9901 §8 defines the
SD-JWT in it: the disclosures and the key binding JWT move to the unprotected header parameters
`disclosures` and `kb_jwt`, and the `sd_hash` of the key binding JWT is taken over the compact
form the SD-JWT would have.

[`DESIGN.md`](../DESIGN.md) had JWS in the compact serialization only. The specifications leave
open what this crate has to decide: how strictly a JSON serialization is read, which signature
the key binding JWT covers when there are several, and what several signatures mean for a
validator.

## Decision

1. **`jose` reads and writes the JWS JSON Serialization.** `JsonJws` is one payload with its
   `JsonSignature`s, parsed from the general or the flattened syntax; `encode_json` signs one
   payload with several `Signer`s. Each signature gives its compact JWS (`to_compact`, `decode`),
   so that verification stays what it is for a compact JWS. The lower layer knows nothing of
   SD-JWT.
2. **Parsing is stricter than RFC 7515 §7.2.1 where leniency helps nobody.** Refused:
   - a member or header parameter named twice, at any depth, in the document and in every
     protected header (RFC 7515 §4 lets a parser refuse; two parsers that disagree on which
     value counts are how signatures get bypassed);
   - a signature without a protected header, or with `alg` only in the unprotected one. RFC 7515
     allows it; an algorithm nobody signed lets whoever handles the token choose how the
     signature is verified;
   - a parameter in both the protected and the unprotected header (RFC 7515 §7.2.1 requires the
     names to be disjoint), and `crit` or `b64` in the unprotected one (RFC 7515 §4.1.11, RFC
     7797 §6 require integrity protection);
   - `signatures` next to the flattened members, an empty `signatures`, and more than
     `JsonJws::MAX_SIGNATURES` (8) signatures: each costs a key lookup and a verification.

   Unknown members are ignored, as RFC 7515 §7.2.1 requires, and not kept. A signature in an
   algorithm this crate does not know, or with a `crit` it does not understand, parses, so that
   the other signatures can be used; it is refused when it is decoded.
3. **`JsonJws` and `SdJwtJson` are `Serialize` and not `Deserialize`.** By the time a
   `Deserialize` implementation sees a document inside another one, the surrounding
   deserializer has settled duplicate names. Parsing goes through `parse` on the text.
4. **`sd_jwt_vc::SdJwtJson` is the SD-JWT of RFC 9901 §8.** `disclosures` and `kb_jwt` are read
   from the first unprotected header and refused anywhere else (§8.3: they "MUST be included in
   the first unprotected header and MUST NOT be present in any following unprotected headers"),
   and in any protected header. Conversion to compact is per
   signature (`to_compact(index)`) and from compact gives the flattened syntax. The builders
   sign with several signers (`sign_json`), each with its own `alg` and `kid`.
5. **The key binding JWT covers the first signature.** RFC 9901 §8.1 takes `sd_hash` over a
   compact serialization "built by concatenating the protected header, the payload, and the
   signature", with the disclosures. The flattened syntax has one signature. For the general
   syntax the text does not say which signature is meant; the `sd_hash` of the example in §8.3
   is the digest over the first one, where `disclosures` and `kb_jwt` stand too.
   `SdJwtJson::sd_hash` does the same. So a holder signs
   one key binding JWT whatever the number of signatures, the order of the signatures is part of
   what it signs, and the signatures after the first are not: dropping one leaves the key
   binding valid, which is the point of serving verifiers that take only one algorithm.
6. **A validator counts the signatures in accepted algorithms.**
   `SdJwtCredentialValidator::validate_json` and `validate_json_v2`:
   - with `SdJwtValidationOptions::accepted_algorithms` set, a signature in another algorithm,
     or in one this crate does not know, is ignored; without the list every signature counts,
     and one in an unknown algorithm fails;
   - every signature that counts must validate exactly as the signature of a compact SD-JWT
     does: the `typ` of its protected header, its key resolved for the issuer, the signature,
     the key bound to `iss` or `issuer`. One failure refuses the credential, whatever the others
     do: an accepted algorithm with a bad signature is evidence of tampering, not a reason to
     fall back to the other algorithm;
   - at least one signature must count;
   - every signature is reported (`SignatureResult`: index, `alg`, `kid`, verified with its
     key reference, ignored, or failed with the error), on success and in
     `SdJwtValidationError::Signatures` alike. Validation goes on after a failure so that the
     report is complete.
7. **Nothing is concluded from an ignored signature.** It is not verified, its key is not
   resolved, and its `typ` and `kid` are not checked. No verified signature covers the header of
   another signature, so anyone who handles the token can add, replace or remove an ignored
   entry; a check of its `kid` against the issuer would refuse tokens without proving anything
   about the ones it lets through. The result carries the `alg` and `kid` the entry claims, for
   an application that wants to apply a rule of its own.
8. **An unprotected header carries `disclosures`, `kb_jwt` and `kid`, and nothing else.** A
   signature that counts and has any other unprotected parameter fails
   (`SdJwtValidationError::UnprotectedHeaderParameter`). `kid` is accepted there because the
   examples of RFC 9901 §8.3 and RFC 7515 Appendix A.6 name their keys so, and because it cannot
   mislead: the key it names must verify the signature and belong to the issuer the signed
   payload names. It is used only when the protected header has no `kid`.

## Consequences

- One credential serves verifiers of either algorithm and of both; a verifier that lists both
  algorithms gets the guarantee of both, one that lists one is not affected by the other.
- A verifier that wants to refuse credentials with signatures it does not know, or with fewer
  signatures than it expects, reads `ValidatedSdJwtVc::signatures`; the validator does not
  decide that.
- An intermediary can remove signatures after the first without breaking the key binding, and
  cannot reorder them or replace the first without breaking it. A verifier that accepts only
  the algorithm of a later signature still needs the first one unchanged when it requires key
  binding.
- The compact types are unchanged. `ValidatedSdJwtVc` and `ValidatedSdJwtCredentialV2` gained
  `signatures`, with one entry for a compact SD-JWT.
- JWS JSON Serialization is not used for JWT credentials, presentations or status list tokens,
  and not for JWE (ADR 0009). Presenting an `SdJwtJson` over a protocol is for the protocol
  crate to define.
- The bound of 8 signatures is a constant. Revisit it if a profile needs more.
