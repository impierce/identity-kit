# ADR 0014: JWS JSON Serialization for SD-JWTs with several signatures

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
   payload with several `Signer`s. Each signature gives the compact JWS it secures (`decode`),
   so that verification stays what it is for a compact JWS. The lower layer knows nothing of
   SD-JWT.
2. **Parsing is stricter than RFC 7515 §7.2.1 where leniency helps nobody.** Refused:
   - a member named twice anywhere in the JWS document, in members this crate does not
     understand included, and a parameter named twice in a protected header (RFC 7515 §4 lets
     a parser refuse; two parsers that pick different values of one name read two different
     tokens). The payload is not a JSON document to the JWS: what a payload with a repeated
     claim name means is decided where it is read, as for a compact JWS;
   - a signature without a protected header, or with `alg` only in the unprotected one. RFC 7515
     allows it; an algorithm nobody signed lets whoever handles the token choose how the
     signature is verified;
   - a parameter in both the protected and the unprotected header (RFC 7515 §7.2.1 requires the
     names to be disjoint), and `crit` or `b64` in the unprotected one (RFC 7515 §4.1.11 and RFC
     7797 §3 require integrity protection);
   - an empty unprotected header, `"header": {}`: RFC 7515 §7.2.1 has the member absent when
     there is no unprotected header;
   - `signatures` next to the flattened members, an empty `signatures`, and more than
     `JsonJws::MAX_SIGNATURES` (8) signatures: each costs a key lookup and a verification.
     The bound is held while the text is read, so a longer array is refused without being
     built.

   A protected `b64` of `true` without `crit` is accepted: it changes nothing, since `true` is
   the default (RFC 7797 §3). `crit` naming `b64`, as RFC 7797 has the unencoded payload
   announced, is refused: an unencoded payload (`b64: false`) and a detached payload are not
   supported.

   Unknown members are ignored, as RFC 7515 §7.2.1 requires: they are held to the rule on
   repeated names, and neither built nor kept. A signature in an algorithm this crate does not
   know, or with a `crit` it does not understand, parses, so that the other signatures can be
   used; it is refused when it is decoded.
3. **`JsonJws` and `SdJwtJson` are `Serialize` and not `Deserialize`.** By the time a
   `Deserialize` implementation sees a document inside another one, the surrounding
   deserializer has settled duplicate names. Parsing goes through `parse` on the text.
4. **`sd_jwt_vc::SdJwtJson` is the SD-JWT of RFC 9901 §8.** `disclosures` and `kb_jwt` are read
   from the first unprotected header and refused anywhere else (§8.3: they "MUST be included in
   the first unprotected header and MUST NOT be present in any following unprotected headers"):
   in a later unprotected header, in any protected header (`from_compact` included), and as a
   member of the JWS or of a signature, where earlier drafts had them and where a lenient reader
   would see an SD-JWT that discloses nothing. `disclosures` is always written, as an empty
   array when nothing is disclosed (§8.1 has it in every SD-JWT); one read without it has no
   disclosures. Conversion to compact is per signature (`to_compact(index)`) and from compact
   gives the flattened syntax. The builders sign with several signers (`sign_json`), each with
   its own `alg` and `kid`, and check every header before the first signature is made, so that
   they do not write what a validator of this crate refuses: a header without a key, two that
   name one key, headers that differ in `typ`, `crit`, each header as it is written and read
   back. In the generic `SdJwtBuilder` a header without a key is refused only when there are
   several signers: a single signer may leave its key unnamed, as its compact `sign` may, and
   the header is then the caller's to make resolvable. The credential builders
   (`SdJwtVcBuilder`, `SdJwtCredentialV2Builder`) require a key reference of every signer, one
   included, as the validators do. Two headers name one key when they have the same `kid`,
   whatever else they carry (a `kid` is the first reference a header makes), the same key by
   value (compared as keys, not as JWKs), or the same first certificate, or, without a `kid`,
   the same `jku`; an `x5c` or `jku` that makes no key reference names none. The validator
   refuses such headers by the same rule, one function for both, so that the two cannot drift
   apart. A `kid` is accepted as the application names it: the builders check that a header
   names a key, not that a given validator can resolve it, and the SD-JWT VC validator
   identifies the issuer of an SD-JWT without `iss` by an `x5c` chain alone.
5. **The key binding JWT covers the first signature.** RFC 9901 §8.1 takes `sd_hash` over a
   compact serialization "built by concatenating the protected header, the payload, and the
   signature", with the disclosures. The flattened syntax has one signature. For the general
   syntax the text does not say which signature is meant; the `sd_hash` of the example in §8.3
   is the digest over the first one, where `disclosures` and `kb_jwt` stand too.
   `SdJwtJson::sd_hash` does the same. So a holder signs one key binding JWT whatever the number
   of signatures. Of the order of the signatures it binds the first position and nothing else:
   the signatures after the first can be removed, exchanged with one another or added without
   breaking the key binding, which is what serves verifiers that take only one algorithm.
6. **Signatures are removed, not added or reordered.** `JsonJws::remove_signature` and
   `SdJwtJson::remove_signature` take one signature out; the others keep their order, and the
   only signature cannot be removed. The SD-JWT refuses to remove the first signature from under
   a key binding JWT, whose `sd_hash` covers it. There is no co-signing: only the issuer signs,
   every signature at once.
7. **A validator counts the signatures in accepted algorithms, and requires the ones it needs.**
   `SdJwtCredentialValidator::validate_json` and `validate_json_v2`:
   - `SdJwtValidationOptions::accepted_algorithms` says which signatures count. With a list, a
     signature in another algorithm, or in one this crate does not know, is ignored. Without a
     list every signature counts, and one in an unknown algorithm fails;
   - `SdJwtValidationOptions::required_algorithms` says which must be there: for each of them,
     a signature that counts in that algorithm (`SdJwtValidationError::MissingSignature`
     otherwise, before any key is looked up). The accepted algorithms alone are an "or": a
     verifier that accepts ES256 and ML-DSA-65 validates a credential from which either
     signature was removed, or whose header was rewritten so that it no longer counts. A
     verifier that relies on both requires both. A required algorithm the accepted list does
     not accept is never there, and every SD-JWT is refused. A compact SD-JWT is held to the
     same option: it is refused when an algorithm other than its own is required;
   - every signature that counts must validate exactly as the signature of a compact SD-JWT
     does: the `typ` of its protected header, its key resolved for the issuer, the signature,
     the key bound to `iss` or `issuer`. One failure refuses the credential, whatever the others
     do: an accepted algorithm with a bad signature is no reason to fall back to the other
     algorithm;
   - at least one signature must count. The only signature of an SD-JWT in an algorithm that is
     not accepted is refused as for a compact SD-JWT (`ValidationError::DisallowedAlgorithm`);
   - no two signatures that count are made with one key (`SdJwtValidationError::RepeatedKey`):
     the same entry given twice would otherwise count as two signatures. Two headers that name
     one key, by the rule of the builders (decision 4), are refused before any key is looked
     up; keys named differently are compared by JWK thumbprint once resolved;
   - all of them are by one party. With `iss`, every key must belong to that issuer. Without
     `iss`, the issuer is the subject of the certificate a signature comes with (SD-JWT VC
     §3.5), and the leaf certificates of the signatures that count must have one subject
     (`SdJwtValidationError::CertificateSubjectMismatch`). A subject name is unique only among
     the certificates of one CA (RFC 5280 §4.1.2.6), so one subject is one name from one CA:
     an equal subject distinguished name, or, when it is empty, the same subject alternative
     names; an equal issuer distinguished name; and verified paths that name the same CAs, from
     the leaf's issuer up, and end at one trust anchor. A name alone would let a party
     certified under one trusted root, or under another CA of the same name, add a signature,
     under the name of an issuer certified elsewhere, to that issuer's credential. The CAs are
     compared by name, not by key, so a CA that rolls its key over (RFC 5280 §4.1.2.6 keeps its
     name) stays one CA. The path comes from the resolver with the key, through the provided
     method `KeyResolver::resolve_key_and_path_at`, which `X509Resolver` answers with an
     `IssuerPath` and the wrappers of the crate forward, as for `resolve_key_at` (ADR 0008).
     Key and path come from one resolution, so the path compared is that of the key verified,
     whatever a later call would answer: asking for the path apart from the key would let a
     resolver whose answer changes between the calls, after a trust list has been refreshed
     say, or a composite resolver choosing another member, lend a key another path. A resolver
     that does not answer it names no issuer path, and its signatures without `iss` are never
     taken to be by one party;
   - what needs no key is checked for every signature that counts before the first key is
     looked up. The keys are then resolved in the order of the serialization, up to the first
     signature that fails; the ones after it are reported as not examined. A refused SD-JWT so
     costs at most one failed lookup;
   - what is wrong with the credential whichever signature is read (its claims, disclosures,
     validity, key binding, status) is reported as that error, as for a compact SD-JWT. What is
     wrong with one signature is reported per signature (`SignatureResult`: index, `alg`, `kid`,
     verified with its key reference, ignored, failed with the error, or not examined), on
     success and in `SdJwtValidationError::Signatures` alike, whose source is the first
     failure. This holds for one signature too: an SD-JWT in the flattened syntax is accepted
     and refused as its compact form is, and a failure of its signature (its `typ`, its key,
     the signature itself) is `Signatures` with one failed result, whose source is the error
     the compact form is refused with. The decision is the same for either serialization; the
     error says per signature what failed.
8. **Nothing is concluded from an ignored signature.** It is not verified, its key is not
   resolved, and its `typ` and `kid` are not checked. No verified signature covers the header of
   another signature, so anyone who handles the token can add, replace or remove an ignored
   entry; a check of its `kid` against the issuer would refuse tokens without proving anything
   about the ones it lets through. The result carries the `alg` and `kid` the entry claims, for
   an application that wants to apply a rule of its own.

   An ignored first signature still carries `disclosures` and `kb_jwt`, and the `sd_hash` is
   still taken over it: the key binding JWT then says that the holder presented that entry, and
   nothing about who made it. The validated credential is what the signatures that verified
   secure.
9. **An unprotected header carries `disclosures`, `kb_jwt` and `kid`, and nothing else.** A
   signature that counts and has any other unprotected parameter fails
   (`SdJwtValidationError::UnprotectedHeaderParameter`). `kid` is accepted there because the
   examples of RFC 9901 §8.3 and RFC 7515 Appendix A.6 name their keys so, and because it cannot
   mislead: the key it names must verify the signature and belong to the issuer the signed
   payload names. It is used only when the protected header has no `kid`. The compact
   serialization has no place for it: converting such a signature to compact is refused, by
   `JsonSignature::to_compact` and `SdJwtJson::to_compact` alike, rather than giving a token that
   names no key.

## Consequences

- One credential serves verifiers of either algorithm and of both. A verifier that needs a
  signature in an algorithm to be there lists it in `required_algorithms`; the accepted list
  alone does not make it present.
- With the default options every signature counts, so an SD-JWT with one signature in an
  algorithm this build does not know (a newer algorithm, or one whose Cargo feature is off) is
  refused. A verifier that wants such signatures ignored lists the algorithms it verifies.
  `JwsAlgorithm::ALL`, every algorithm the crate knows, ignores only the names the crate does
  not know: an algorithm whose Cargo feature is off is in it, so a signature in that algorithm
  still counts and fails. A list without the algorithms of the features that are off ignores
  those too.
- A verifier that wants to refuse credentials with signatures it does not know reads
  `ValidatedSdJwtVc::signatures`; the validator does not decide that.
- An intermediary can remove, exchange or add signatures after the first without breaking the
  key binding, and cannot replace or move the first one without breaking it. A verifier that
  accepts only the algorithm of a later signature still needs the first one unchanged when it
  requires key binding.
- The compact types are unchanged but for one behaviour. `ValidatedSdJwtVc` and
  `ValidatedSdJwtCredentialV2` gained `signatures`, with one entry for a compact SD-JWT. The
  one behaviour: `KeyBinding::claims`, which the compact `sign_key_binding` uses as well, no
  longer writes a further claim named `aud`, `iat`, `nonce` or `sd_hash` over the binding's
  own. Before, `with_claim("nonce", ...)` replaced the nonce the binding was made with; now
  the binding's own values are written, the ones a verifier checks.
- JWS JSON Serialization is not used for JWT credentials, presentations or status list tokens,
  and not for JWE (ADR 0009). Presenting an `SdJwtJson` over a protocol is for the protocol
  crate to define.
- The bound of 8 signatures is a constant. Revisit it if a profile needs more.
