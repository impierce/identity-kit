# Features

Everything `identity-kit` implements or plans to implement, grouped by module. The architecture
behind the list is in [`DESIGN.md`](DESIGN.md); each planned row links to the GitHub issue that
tracks it. Tick a row off in the pull request that implements it.

| Status | Meaning                                      |
| ------ | -------------------------------------------- |
| ✅     | Implemented on `main`, covered by spec tests |
| 🚧     | In progress                                  |
| 📋     | Planned, issue open                          |

The _Cargo feature_ column is empty where the functionality is always compiled in. All features are
additive; see [`DESIGN.md`](DESIGN.md#features) for what each one pulls in.

## Lower layer

### `did`: DID data model

| Feature                                                                                                      | Status | Cargo feature | Specification                                                                                     | Issue                                                   |
| ------------------------------------------------------------------------------------------------------------ | :----: | ------------- | ------------------------------------------------------------------------------------------------- | ------------------------------------------------------- |
| `Did` and `DidUrl`: parsing, validation, `join`, serde as strings                                            |   ✅   |               | [DID Core §3.1, §3.2](https://www.w3.org/TR/did-core/#identifier), [RFC 3986][rfc3986]           | [#5](https://github.com/impierce/identity-kit/issues/5) |
| `DidMethod`: method name with optional namespace (`did:demo`, `did:demo:dev`), `matches` a `Did`, serde as string |   ✅   |               | [DID Core §3.1](https://www.w3.org/TR/did-core/#did-syntax)                                      | [#51](https://github.com/impierce/identity-kit/issues/51) |
| `DidDocument`, `VerificationMethod`, `Service`, verification relationships, open extension properties        |   ✅   |               | [DID Core][did-core], [Controlled Identifiers 1.0][cid]                                           | [#6](https://github.com/impierce/identity-kit/issues/6) |
| Document operations: builder, insert/remove methods and services, relationship management, method resolution |   ✅   |               | [DID Core][did-core]                                                                              | [#6](https://github.com/impierce/identity-kit/issues/6) |
| `ResolutionResult`, document and resolution metadata, error vocabulary                                       |   ✅   |               | [DID Resolution][did-resolution]                                                                  | [#6](https://github.com/impierce/identity-kit/issues/6) |
| Deterministic JSON representation (`@context` first, empties omitted, insertion order kept)                  |   ✅   |               | [DID Core §6.2](https://www.w3.org/TR/did-core/#json)                                             | [#6](https://github.com/impierce/identity-kit/issues/6) |

### `jose`: JWK, JWS and JWE

| Feature                                                                | Status | Cargo feature | Specification                                                         | Issue                                                   |
| ---------------------------------------------------------------------- | :----: | ------------- | --------------------------------------------------------------------- | ------------------------------------------------------- |
| `Jwk` with private parameters redacted from `Debug`, `public()` view   |   ✅   |               | [RFC 7517][rfc7517]                                                   | [#7](https://github.com/impierce/identity-kit/issues/7) |
| SHA-256 JWK thumbprint                                                 |   ✅   |               | [RFC 7638][rfc7638]                                                   | [#7](https://github.com/impierce/identity-kit/issues/7) |
| `Jwk::from_spki_der` for keys returned by KMS and HSM backends         |   ✅   |               | [RFC 5280 §4.1.2.7](https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.7) | [#7](https://github.com/impierce/identity-kit/issues/7) |
| `ecdsa_signature_from_der` (strict DER) and `normalize_ecdsa_signature` (low `s` for ES256K), for signatures returned by KMS and HSM backends |   ✅   |               | [RFC 3279 §2.2.3](https://www.rfc-editor.org/rfc/rfc3279#section-2.2.3), [RFC 7518 §3.4](https://www.rfc-editor.org/rfc/rfc7518#section-3.4) | [#61](https://github.com/impierce/identity-kit/issues/61) |
| `Jwk::from_pkcs1_der` and `to_pkcs1_der` for RSA public keys that vaults return as PKCS #1 |   ✅   |               | [RFC 8017 Appendix A.1.1](https://www.rfc-editor.org/rfc/rfc8017#appendix-A.1.1) | [#69](https://github.com/impierce/identity-kit/issues/69) |
| Compact JWS decode, `Signer` and `JwsVerifier` traits, async `encode_compact` |   ✅   |               | [RFC 7515][rfc7515]                                                   | [#7](https://github.com/impierce/identity-kit/issues/7) |
| `DefaultVerifier`: EdDSA, ES256 (ES384 is in `JwsAlgorithm` but not verified) |   ✅   |               | [RFC 7518][rfc7518], [RFC 8037][rfc8037]                              | [#7](https://github.com/impierce/identity-kit/issues/7) |
| ES256K verification via `k256`                                         |   ✅   | `secp256k1`   | [RFC 8812][rfc8812]                                                   | [#7](https://github.com/impierce/identity-kit/issues/7) |
| RSA algorithms (RS256, PS256), verification only ([ADR 0001](adr/0001-rsa-verification-only.md)) |   ✅   | `rsa`         | [RFC 7518 §3.3, §3.5](https://www.rfc-editor.org/rfc/rfc7518#section-3.3) | [#7](https://github.com/impierce/identity-kit/issues/7) |
| ML-DSA-44, ML-DSA-65, ML-DSA-87 verification: pure ML-DSA, empty context string |   ✅   | `ml-dsa`      | [RFC 9964 §5][rfc9964], [FIPS 204][fips204]                           |                                                         |
| `AKP` keys: `pub`, `priv` (32-byte seed, redacted like `d`), thumbprint over `alg`, `kty`, `pub`, `Jwk::from_ml_dsa_public` |   ✅   |               | [RFC 9964 §3, §4, §6][rfc9964]                                        |                                                         |
| `Jwk::from_spki_der` with `KeyType::Akp`: ML-DSA keys returned by KMS backends, parameter set from the algorithm OID |   ✅   | `ml-dsa`      | [RFC 9881 §2, §4][rfc9881]                                            |                                                         |
| `ml_dsa_external_mu`: the μ a remote signer (AWS KMS `EXTERNAL_MU`, an HSM) signs in place of a long signing input |   ✅   | `ml-dsa`      | [FIPS 204 Algorithm 2][fips204], [RFC 9964 §5][rfc9964]               |                                                         |
| `AcceptedAlgorithms`: the algorithms a validator accepts a signature in, every one by default, none for an empty list; from an array, a slice or a `Vec` of `JwsAlgorithm`, the `alg` names this crate knows (the fully-specified `Ed25519` and `Ed448` of RFC 9864 have no counterpart); governs the `alg` of the JWS, not the signatures of an `x5c` chain's certificates |   ✅   |               | [RFC 8725 §3.1][rfc8725]                                              |                                                         |
| `JsonJws`: the JWS JSON Serialization, general and flattened, one payload under up to 8 signatures; refuses repeated member names, `alg` outside the protected header, a parameter in both headers, `crit` and `b64` unprotected, an empty `header`, more signatures than the bound while the text is read; `encode_json` with several `Signer`s, every header checked before the first signature; the compact JWS of each signature; `remove_signature` ([ADR 0014](adr/0014-jws-json-serialization-with-several-signatures.md)) |   ✅   |               | [RFC 7515 §7.2, Appendix A.6, A.7][rfc7515]                           |                                                         |
| `JwtClaims` and `OneOrMany` moved down from `vc` ([ADR 0006](adr/0006-extension-points-identity-and-key-reference.md)) |   ✅   |               | [RFC 7519][rfc7519]                                                   | [#54](https://github.com/impierce/identity-kit/issues/54) |
| `CompactJwe`: decode, encrypt and decrypt in the compact serialization with `ECDH-ES` on P-256 (Concat KDF) and `A128GCM`/`A256GCM`, for encrypted responses ([ADR 0009](adr/0009-jwe-for-encrypted-responses.md)) |   ✅   | `jwe`         | [RFC 7516][rfc7516], [RFC 7518 §4.6, §5.3][rfc7518], [OID4VP §8.3][oid4vp], [HAIP §5][haip] | [#183](https://github.com/impierce/identity-kit/issues/183) |
| `JweDecrypter` trait for the recipient's key, `EcdhKey` for a per-request P-256 key kept as a private JWK |   ✅   | `jwe`         | [RFC 7518 §4.6][rfc7518], [HAIP §5][haip]                             | [#183](https://github.com/impierce/identity-kit/issues/183) |

### `keys`: key stores

| Feature                                                                                  | Status | Cargo feature  | Specification                                   | Issue                                                     |
| ---------------------------------------------------------------------------------------- | :----: | -------------- | ----------------------------------------------- | --------------------------------------------------------- |
| `KeyStore` trait: opaque `KeyId`, one algorithm per key, declared capabilities, async `sign` |   ✅   |                |                                                 | [#8](https://github.com/impierce/identity-kit/issues/8)   |
| `KeySigner` adapter implementing `jose::Signer` over any `KeyStore`                       |   ✅   |                | [RFC 7515][rfc7515]                             | [#8](https://github.com/impierce/identity-kit/issues/8)   |
| `KeySigner` over an owned store handle (`Arc<dyn KeyStore>`), and from a known public JWK |   ✅   |                |                                                 | [#62](https://github.com/impierce/identity-kit/issues/62) |
| `InMemoryKeyStore` with optional deterministic seed                                       |   ✅   | `in-memory`    |                                                 | [#8](https://github.com/impierce/identity-kit/issues/8)   |
| `SoftwareKeyStore`: private JWK set file, permission check, `zeroize`, atomic writes       |   ✅   | `software`     | [RFC 7517 §5](https://www.rfc-editor.org/rfc/rfc7517#section-5) | [#8](https://github.com/impierce/identity-kit/issues/8)   |
| ML-DSA-44/65/87 in `InMemoryKeyStore` and `SoftwareKeyStore`: generate, load an `AKP` key with `priv`, hedged signing |   ✅   | `ml-dsa`       | [RFC 9964][rfc9964], [FIPS 204][fips204]        |                                                           |
| `keys::testsuite`: one behavioural suite every backend must pass                           |   ✅   | `test-vectors` |                                                 | [#8](https://github.com/impierce/identity-kit/issues/8)   |
| `Pkcs11KeyStore`, tested against SoftHSM2 in CI                                           |   ✅   | `pkcs11`       | [PKCS #11 v3.1][pkcs11]                         | [#13](https://github.com/impierce/identity-kit/issues/13) |

### `identity`: the signing party

| Feature                                                                                                  | Status | Cargo feature | Specification                                   | Issue                                                     |
| -------------------------------------------------------------------------------------------------------- | :----: | ------------- | ----------------------------------------------- | --------------------------------------------------------- |
| `Identity` trait, `IdentityKind` (`Did(DidMethod)`, `JwkThumbprint`), `Identifier` ([ADR 0006](adr/0006-extension-points-identity-and-key-reference.md)) |   ✅   |               | [RFC 7638][rfc7638], [SIOPv2][siopv2]           | [#52](https://github.com/impierce/identity-kit/issues/52) |
| `KeyStoreIdentity`: vendor-agnostic implementation over any `KeyStore` and the registered `DidProducer`s, opt-in key generation |   ✅   |               |                                                 | [#52](https://github.com/impierce/identity-kit/issues/52) |
| `KeyStoreIdentity` publishes the key with its RFC 7638 thumbprint as `kid`, never the store's key id: one `did:jwk` per key and `alg`, whatever store holds it |   ✅   |               | [did:jwk][did-jwk], [RFC 7638][rfc7638]          | [#174](https://github.com/impierce/identity-kit/issues/174) |

### `resolver`: resolution and production

| Feature                                                                             | Status | Cargo feature | Specification                    | Issue                                                   |
| ----------------------------------------------------------------------------------- | :----: | ------------- | -------------------------------- | ------------------------------------------------------- |
| `DidResolver` and `DidProducer` traits, `MethodCapabilities`                        |   ✅   |               | [DID Resolution][did-resolution] | [#9](https://github.com/impierce/identity-kit/issues/9) |
| `Resolver` registry with builder, `DocumentCache` with TTL                          |   ✅   |               | [DID Resolution][did-resolution] | [#9](https://github.com/impierce/identity-kit/issues/9) |
| DID URL dereferencing and `resolve_public_key`                                      |   ✅   |               | [DID Resolution §4][did-resolution] | [#9](https://github.com/impierce/identity-kit/issues/9) |
| `KeyReference`, `KeyRole`, generic `KeyResolver` and `CompositeKeyResolver`; `kid`, relative `kid` + `iss`, `jwk` header, `cnf` ([ADR 0006](adr/0006-extension-points-identity-and-key-reference.md)) |   ✅   |               | [RFC 7515 §4.1][rfc7515], [RFC 7800][rfc7800] | [#53](https://github.com/impierce/identity-kit/issues/53) |
| `DocumentKeyResolver`: resolves DID URLs of DID documents supplied by the caller, under the role's relationship, Multikeys as JWKs; other DIDs, DID URLs with a path or query and other kinds of reference are `Unsupported` and fall through a `CompositeKeyResolver`, while a supplied DID's missing method or wrong relationship is a final error |   ✅   |               | [DID Core §5.2, §5.3][did-core] | [#141](https://github.com/impierce/identity-kit/issues/141) |
| `JwksResolver`: HTTPS `iss` + `kid` over JWT VC issuer metadata (`jwks`, `jwks_uri`)             |   ✅   | `jwks`        | [SD-JWT VC §3.5][sd-jwt-vc]      | [#53](https://github.com/impierce/identity-kit/issues/53) |
| `JwtValidator` for plain JWTs (access tokens): `alg` allow-list, `typ`, signature, key bound to `iss`, `iss`, `aud`, `exp`/`nbf`/`iat` with leeway, required claims | ✅ | | [RFC 7519 §7.2][rfc7519], [RFC 8725][rfc8725], [RFC 9068][rfc9068] | [#121](https://github.com/impierce/identity-kit/issues/121) |
| `X509Resolver`: the key of an `x5c` certificate chain validated against the application's trust anchors (RFC 5280 path validation by `rustls-webpki`, at the validation time), the signing certificate not self-signed, as HAIP requires; `iss` binds only as an `https` URL whose host is a `dNSName` of that certificate ([ADR 0008](adr/0008-x509-certificate-chains.md)) |   ✅   | `x509`        | [RFC 7515 §4.1.6][rfc7515], [RFC 5280 §6][rfc5280], [SD-JWT VC §3.5][sd-jwt-vc], [HAIP §6.1.1][haip] | [#164](https://github.com/impierce/identity-kit/issues/164) |
| `X509Resolver::with_pinned` and `with_pinned_pem`: end-entity certificates the application trusts for themselves, beside its trust anchors or without any; a chain whose leaf is one, octet for octet, validates without a path to a trust anchor and although self-signed, within the leaf's validity period; a CA certificate, a `keyUsage` that does not sign tokens or an unsupported key refused as a pin; scope per resolver, held to one Issuer through `IssuerPolicy` ([ADR 0015](adr/0015-pinned-end-entity-certificates.md)) |   ✅   | `x509`        | [OID4VP §5.9.3][oid4vp], [RFC 5280 §6.1.1][rfc5280], [HAIP §5][haip] | [#197](https://github.com/impierce/identity-kit/issues/197) |
| ML-DSA-44, ML-DSA-65 and ML-DSA-87 certificates in an `x5c` chain: the leaf's key as an `AKP` JWK, certificates signed with pure ML-DSA and verified with the `ml-dsa` crate behind `rustls-webpki`, paths mixing ML-DSA with other algorithms; parameters absent, no HashML-DSA, no key usage for encryption or key establishment ([ADR 0013](adr/0013-ml-dsa-certificates-in-x509-chains.md)) |   ✅   | `x509`, `ml-dsa` | [RFC 9881 §2 to §5, §8.3][rfc9881], [RFC 9964][rfc9964] |  |
| `X509Certificate`: subject, Subject Alternative Names, validity, key identifiers, SHA-256 thumbprint and public key of a certificate; `binds` an `iss` through a Subject Alternative Name; `same_subject`: an equal subject name, or the same Subject Alternative Names for an empty one, from one issuer name |   ✅   | `x509`        | [RFC 5280 §4][rfc5280], [SD-JWT VC §3.5][sd-jwt-vc] | [#164](https://github.com/impierce/identity-kit/issues/164) |
| `X509Certificate::extended_key_usage`: the key purposes of a certificate | ✅ | `x509` | [RFC 5280 §4.2.1.12][rfc5280] | [#234](https://github.com/impierce/identity-kit/issues/234) |
| `X509Certificate::chain_matches_authority_key_identifiers`: whether an `x5c` chain matches an `aki` trusted authorities query, an Authority Key Identifier of any of its certificates equal to one of the query's values; the chain read, not validated |   ✅   | `x509`        | [OID4VP §6.1.1.1][oid4vp], [RFC 5280 §4.2.1.1][rfc5280], [HAIP §5][haip] | [#177](https://github.com/impierce/identity-kit/issues/177) |
| `KeyReference::candidates`: every reference a token carries, the verifier's resolvers choosing the mechanism; `KeyResolver::resolve_key_at` with the validation time; `KeyResolver::resolve_key_and_path_at`, the key with the CA names and trust anchor its chain validated along (`ResolvedKey`, `IssuerPath`) |   ✅   |               | [SD-JWT VC §3.5][sd-jwt-vc]      | [#164](https://github.com/impierce/identity-kit/issues/164) |
| `PolicyKeyResolver` and `IssuerKeyPolicy`: each Issuer held to the key resolution mechanisms and trust anchors the verifier allows, the token's `iss` reaching the resolver through `KeyResolver::resolve_key_for` (`KeyRequest`), a refused reference passed over (`KeyResolutionError::Refused`); `IssuerPolicy`: an HTTPS Issuer held to its key set or to chains under its own anchors, a DID Issuer to its document, a token without `iss` placed by its leaf certificate, holder keys and unlisted Issuers by resolvers of their own ([ADR 0010](adr/0010-issuer-key-policy.md)) |   ✅   |               | [SD-JWT VC §3.5][sd-jwt-vc]      | [#175](https://github.com/impierce/identity-kit/issues/175) |
| `CertifiedSigner`, `Signer::x5c`, `JwsHeader::with_x5c` and `for_signer`: tokens signed with a certificate chain in `x5c` |   ✅   |               | [RFC 7515 §4.1.6][rfc7515], [HAIP §6.1.1][haip] | [#164](https://github.com/impierce/identity-kit/issues/164) |
| `jku` key set URLs: in `KeyReference`, resolver to follow                                        |   📋   |               | [RFC 7515 §4.1][rfc7515]         | [#53](https://github.com/impierce/identity-kit/issues/53) |

### `methods`: DID methods

| Feature                                                                                                | Status | Cargo feature | Specification                                                      | Issue                                                     |
| ------------------------------------------------------------------------------------------------------ | :----: | ------------- | ------------------------------------------------------------------ | --------------------------------------------------------- |
| `did:key`: Ed25519, P-256, secp256k1, RSA and X25519 multicodec keys, base58btc multibase; `AKP` (ML-DSA) keys refused as too long ([ADR 0012](adr/0012-ml-dsa-not-in-did-key-and-did-jwk.md)) |   ✅   | `did-key`     | [did:key][did-key], [multicodec][multicodec], [multibase][multibase] | [#10](https://github.com/impierce/identity-kit/issues/10) |
| `did:jwk`: base64url JWK as method-specific id, created in JCS canonical form; `AKP` (ML-DSA) keys refused as too long ([ADR 0012](adr/0012-ml-dsa-not-in-did-key-and-did-jwk.md)) |   ✅   | `did-jwk`     | [did:jwk][did-jwk], [RFC 8785][rfc8785]                            | [#10](https://github.com/impierce/identity-kit/issues/10), [#30](https://github.com/impierce/identity-kit/issues/30) |
| `did:web`: origin mapping, resolver over an injected `HttpClient`, hardened default client, producer   |   ✅   | `did-web`, `reqwest` | [did:web][did-web]                                                 | [#10](https://github.com/impierce/identity-kit/issues/10) |
| `ReqwestClient::builder` for development and tests: `dangerous_allow_loopback`, `dangerous_allow_private_network`; plain `http` only when every address is local, link-local always refused; the fetch helpers (DID configuration, Linked VP, JWKS, status list redirects) defer `http` URLs to it through `HttpClient::allows_plain_http` | ✅ | `local-network` | [did:web][did-web] | [#37](https://github.com/impierce/identity-kit/issues/37), [#162](https://github.com/impierce/identity-kit/issues/162) |

## Upper layer

### `vc`: verifiable credentials

| Feature                                                                                                     | Status | Cargo feature | Specification                                  | Issue                                                     |
| ----------------------------------------------------------------------------------------------------------- | :----: | ------------- | ---------------------------------------------- | --------------------------------------------------------- |
| `Credential` and `Presentation` builders for the VCDM 1.1 JWT profile, `to_jwt_claims` mapping              |   ✅   | `vc`          | [VCDM 1.1 §6.3.1][vcdm11-jwt]                  | [#11](https://github.com/impierce/identity-kit/issues/11) |
| `CredentialV2` and `EnvelopedVc` for VCDM 2.0 enveloped credentials                                         |   ✅   | `vc`          | [VCDM 2.0][vcdm20], [VC-JOSE-COSE][vc-jose-cose] | [#11](https://github.com/impierce/identity-kit/issues/11) |
| `JwtCredentialValidator`, `JwtPresentationValidator`: issuer and holder binding, clock-skew leeway, `FailFast`, `StatusCheck` hook |   ✅   | `vc`          | [VCDM 1.1][vcdm11], [VCDM 2.0][vcdm20]         | [#11](https://github.com/impierce/identity-kit/issues/11) |
| `JwtPresentationValidator::validate_v2`, `decode_presentation_v2`: VCDM 2.0 `vp+jwt` presentations of enveloped `vc+jwt` credentials |   ✅   | `vc`          | [VCDM 2.0][vcdm20], [VC-JOSE-COSE][vc-jose-cose] | [#36](https://github.com/impierce/identity-kit/issues/36) |
| Additional accepted header `typ` values per validation (`additional_typ`)                                   |   ✅   | `vc`          | [VCDM 1.1][vcdm11], [VC-JOSE-COSE][vc-jose-cose] | [#34](https://github.com/impierce/identity-kit/issues/34) |
| `accepted_algorithms` of `CredentialValidationOptions` (the credential JWT) and of `PresentationValidationOptions` (the presentation JWT alone; `with_accepted_algorithms_for_presentation_and_credentials` sets one list on the presentation, its credentials and their key binding JWTs): a token in another algorithm is refused once its header is decoded, its claims not read, its key not resolved and its signature not verified (`ValidationError::DisallowedAlgorithm`) |   ✅   | `vc`          | [RFC 8725 §3.1][rfc8725], [OID4VP Appendix B.1.3.1][oid4vp]            |                                                           |
| One format-agnostic `StatusCheck` over `CredentialStatus::{Vcdm, StatusClaim}`, replacing `SdJwtStatusCheck` |   ✅   | `vc`          | [VCDM 1.1][vcdm11], [Token Status List][status-list] | [#55](https://github.com/impierce/identity-kit/issues/55) |
| `status` claim of JWT credentials (Token Status List §6.1) checked beside `credentialStatus`, as `CredentialStatus::StatusClaim` |   ✅   | `vc`, `status-list` | [VCDM 1.1][vcdm11], [VC-JOSE-COSE][vc-jose-cose], [Token Status List][status-list] | [#93](https://github.com/impierce/identity-kit/issues/93) |
| `ClaimPath` moved out of the `sd-jwt` feature, `utoipa` schema                                               |   ✅   | `vc`, `utoipa` | [SD-JWT VC §5.6.1][sd-jwt-vc], [OID4VP §7][oid4vp] | [#56](https://github.com/impierce/identity-kit/issues/56) |
| `vc::Timestamp`: an instant in UTC that serializes as RFC 3339 and converts to and from `NumericDate` seconds, the type of every timestamp in the upper layer, built on `time` instead of the unmaintained `chrono` ([ADR 0011](adr/0011-timestamps-on-time.md)) |   ✅   | `vc`           | [RFC 3339 §5.6][rfc3339], [RFC 7519 §2][rfc7519] | [#181](https://github.com/impierce/identity-kit/issues/181) |
| VCDM 1.1 JWT profile deprecated outside domain linkage: deprecated aliases `vc::Credential`, `vc::Presentation`, `DecodedCredential`, `DecodedPresentation`, deprecated `decode_credential`, `decode_presentation` and 1.1 `validate` methods; `domain_linkage::Credential` and `domain_linkage::DecodedCredential` without the deprecation ([ADR 0007](adr/0007-deprecate-vcdm-1-1-jwt-profile.md)) |   ✅   | `vc`, `domain-linkage` | [VCDM 2.0][vcdm20], [VC-JOSE-COSE][vc-jose-cose], [DID Configuration][did-config] | [#168](https://github.com/impierce/identity-kit/issues/168) |

### `sd_jwt_vc`: SD-JWT verifiable credentials

| Feature                                                              | Status | Cargo feature | Specification                                  | Issue                                                     |
| -------------------------------------------------------------------- | :----: | ------------- | ---------------------------------------------- | --------------------------------------------------------- |
| Builder with first-class `jti`, parser, `SdJwtCredentialValidator`   |   ✅   | `sd-jwt`      | [RFC 9901][rfc9901], [SD-JWT VC][sd-jwt-vc]    | [#12](https://github.com/impierce/identity-kit/issues/12) |
| Type metadata                                                        |   ✅   | `sd-jwt`      | [SD-JWT VC §6][sd-jwt-vc]                      | [#12](https://github.com/impierce/identity-kit/issues/12) |
| `SdJwtCredentialV2`: a VCDM 2.0 credential secured with SD-JWT (`vc+sd-jwt`, `application/vc+sd-jwt`), told apart from an SD-JWT VC by `typ` and payload | ✅ | `sd-jwt` | [VC-JOSE-COSE §3.2.1][vc-jose-cose] | [#49](https://github.com/impierce/identity-kit/issues/49) |
| `SdJwtCredentialV2Builder`: conceal credential properties, decoys, `cnf`, `status`, `iat`/`exp` beside `validFrom`/`validUntil` | ✅ | `sd-jwt` | [VC-JOSE-COSE §3.2.1][vc-jose-cose], [RFC 9901][rfc9901] | [#49](https://github.com/impierce/identity-kit/issues/49) |
| `SdJwtCredentialValidator::validate_v2`: issuer binding, validity period, key binding, `credentialStatus` and `status` | ✅ | `sd-jwt` | [VC-JOSE-COSE §3.2.1][vc-jose-cose], [RFC 9901 §7][rfc9901] | [#49](https://github.com/impierce/identity-kit/issues/49) |
| `JwtPresentationValidator::validate_v2` and `decode_presentation_v2` unwrap `application/vc+sd-jwt` envelopes (`EnvelopedVc::to_sd_jwt`, `PresentedCredentialV2`), key binding required per `PresentationValidationOptions::key_binding` | ✅ | `sd-jwt` | [VC-JOSE-COSE §3.2.2][vc-jose-cose] | [#49](https://github.com/impierce/identity-kit/issues/49) |
| Key binding with the holder key from `cnf.kid` (resolved through `KeyReference`)      |   ✅   | `sd-jwt`      | [RFC 7800 §3.4][rfc7800]                       | [#53](https://github.com/impierce/identity-kit/issues/53) |
| `accepted_algorithms` of `SdJwtValidationOptions` (the issuer-signed JWT, refused before the SD-JWT is parsed) and of `KeyBindingOptions` (the key binding JWT), one list each as `sd-jwt_alg_values` and `kb-jwt_alg_values` are; the lists hold the `alg` names this crate knows, so an announced `Ed25519` (RFC 9864) has no counterpart in them | ✅ | `sd-jwt` | [RFC 8725 §3.1][rfc8725], [OID4VP Appendix B.3.4][oid4vp] | |
| `SdJwtJson`: the SD-JWT in the JWS JSON Serialization, `disclosures` and `kb_jwt` in the first unprotected header, `sd_hash` over the first signature, `select`/`disclose`/`sign_key_binding`, to and from the compact serialization, `remove_signature`; `disclosures` and `kb_jwt` outside the first unprotected header refused, `disclosures` always written; `sign_json` on `SdJwtBuilder`, `SdJwtVcBuilder` and `SdJwtCredentialV2Builder` for one credential signed in several algorithms, ES256 and ML-DSA-65 say, refusing headers a validator refuses before anything is signed (of several signers in `SdJwtBuilder`, whose single signer may leave its key unnamed as in the compact form) ([ADR 0014](adr/0014-jws-json-serialization-with-several-signatures.md)) | ✅ | `sd-jwt` | [RFC 9901 §8][rfc9901], [RFC 9964][rfc9964] | |
| `SdJwtCredentialValidator::validate_json` and `validate_json_v2`: every signature in an accepted algorithm validated as that of a compact SD-JWT, signatures in other algorithms ignored without a key lookup (with a list, an unknown algorithm too; without one, a signature in an unknown algorithm counts and fails), except the only signature, refused as that of a compact SD-JWT (`DisallowedAlgorithm`, or `UnsupportedAlgorithm` for an unknown algorithm), at least one counting; `SdJwtValidationOptions::required_algorithms` for the algorithms a signature must be there in (`MissingSignature`), compact SD-JWTs included; no two counting signatures by one key (`RepeatedKey`), certificates of one subject from one CA, along the same CA names to one trust anchor, without `iss` (`CertificateSubjectMismatch`); keys resolved up to the first failure; a `SignatureResult` per signature (`ValidatedSdJwtVc::signatures`, `SdJwtValidationError::Signatures`) ([ADR 0014](adr/0014-jws-json-serialization-with-several-signatures.md)) | ✅ | `sd-jwt` | [RFC 9901 §8.4][rfc9901], [RFC 8725 §3.1][rfc8725] | |
| `KeyBindingPolicy::WhenCnf`: key binding required of every credential with `cnf`, alone or enveloped in a presentation, for a Verifier; `WhenRequested`, the default, for a Holder | ✅ | `sd-jwt` | [RFC 9901 §7.3][rfc9901], [HAIP §6.1.1.1][haip] | [#176](https://github.com/impierce/identity-kit/issues/176) |

### `mdoc`: mobile documents

| Feature | Status | Cargo feature | Specification | Issue |
| ------- | :----: | ------------- | ------------- | ----- |
| `mdoc::cbor`: CBOR data items, a repeated map key and deep nesting refused, `to_json` | ✅ | `mdoc` | [RFC 8949][rfc8949] | [#234](https://github.com/impierce/identity-kit/issues/234) |
| `IssuerSigned`, `MobileSecurityObject`: parse, `select` elements to disclose, base64url as OpenID4VCI has it | ✅ | `mdoc` | [ISO/IEC 18013-5 §9.1.2][iso18013-5] | [#234](https://github.com/impierce/identity-kit/issues/234) |
| `MdocBuilder`: issue under the certificate chain of a `Signer`, SHA-256, SHA-384 or SHA-512 digests, key authorizations, `status` | ✅ | `mdoc` | [ISO/IEC 18013-5 §9.1.2][iso18013-5] | [#234](https://github.com/impierce/identity-kit/issues/234) |
| `DeviceResponse`, `Document::sign`: present with a `deviceSignature` over a `SessionTranscript` | ✅ | `mdoc` | [ISO/IEC 18013-5 §9.1.3][iso18013-5], [OID4VP Appendix B.2][oid4vp] | [#234](https://github.com/impierce/identity-kit/issues/234) |
| `MdocValidator`: certificate chain through `KeyResolver` with the extended key usage of the document type, issuer signature, digests, validity, `StatusCheck`, device signature and key authorizations; `deviceMac` refused | ✅ | `mdoc` | [ISO/IEC 18013-5 §9.3.1][iso18013-5], [HAIP][haip] | [#234](https://github.com/impierce/identity-kit/issues/234) |

### `status_list`: Token Status List

| Feature                                                              | Status | Cargo feature | Specification                                  | Issue                                                     |
| -------------------------------------------------------------------- | :----: | ------------- | ---------------------------------------------- | --------------------------------------------------------- |
| `Status`, `StatusListRef`, `StatusMechanism`                         |   ✅   | `status-list` | [Token Status List][status-list]               | [#12](https://github.com/impierce/identity-kit/issues/12) |
| `StatusType` serializes as its registered name or its number, `FromStr`, `utoipa` schema | ✅ | `status-list`, `utoipa` | [Token Status List][status-list] | [#101](https://github.com/impierce/identity-kit/issues/101) |
| `StatusListCheck` asks for `application/statuslist+jwt`, reads gzip-encoded tokens and follows up to three redirects, each through the `HttpClient` (`HttpClient::get_accepting`, `HttpResponse::location`) | ✅ | `status-list`, `reqwest` | [Token Status List][status-list] | [#102](https://github.com/impierce/identity-kit/issues/102) |
| The Token Status List in its own module and feature, out of `sd_jwt_vc`: a `vc` build without `sd-jwt` checks the `status` claim of JWT credentials; deprecated aliases in `sd_jwt_vc` for one release | ✅ | `status-list` | [Token Status List][status-list] | [#132](https://github.com/impierce/identity-kit/issues/132) |
| `StatusListCheck::with_accepted_algorithms`, `accepted_algorithms`: a status list token signed in another algorithm is refused on its header, before its list is decompressed and its key resolved (`StatusError::DisallowedAlgorithm`); the list is the check's own, apart from the credential's | ✅ | `status-list`, `did-web` | [RFC 8725 §3.1][rfc8725], [Token Status List §8.3][status-list] | |
| Status list token refused when issued (`iat`) after the validation time or expired (`exp`), each within the validation's leeway: `StatusListToken::status_of` and `StatusCheck::check` take `TimeOptions`, `StatusListError::NotYetIssued` | ✅ | `status-list` | [Token Status List §8.3][status-list] | [#131](https://github.com/impierce/identity-kit/issues/131) |

### `domain_linkage`: DID configuration

| Feature                                                                              | Status | Cargo feature    | Specification                              | Issue                                                     |
| ------------------------------------------------------------------------------------ | :----: | ---------------- | ------------------------------------------ | --------------------------------------------------------- |
| `DomainLinkageConfiguration` and credential builder                                  |   ✅   | `domain-linkage` | [Well Known DID Configuration][did-config] | [#12](https://github.com/impierce/identity-kit/issues/12) |
| Validator: `iss == sub`, single `origin`, `exp` present, subject matches, at-least-one across DIDs |   ✅   | `domain-linkage` | [Well Known DID Configuration][did-config] | [#12](https://github.com/impierce/identity-kit/issues/12) |
| `LinkedDomains` service entries: `service` builds one, `services` reads the origin string, `{"origins": [...]}` and array forms from a document, invalid entries reported | ✅ | `domain-linkage` | [Well Known DID Configuration][did-config] | [#38](https://github.com/impierce/identity-kit/issues/38) |
| `fetch_configuration` over an `HttpClient` (HTTPS only): "not published" (`404`/`410`) told apart from failures, which keep their cause | ✅ | `domain-linkage` | [Well Known DID Configuration][did-config] | [#38](https://github.com/impierce/identity-kit/issues/38) |
| `DomainLinkageClient`: fetches and validates an origin, one DID at an origin, or every origin of a DID document or resolved DID (at most `max_origins`, 32 by default, fetched), reporting per origin | ✅ | `domain-linkage` | [Well Known DID Configuration][did-config] | [#38](https://github.com/impierce/identity-kit/issues/38) |
| `DomainLinkageValidator` validates at most `max_credentials` (32 by default) entries of a configuration; the rest report `TooManyCredentials` without resolving their issuer | ✅ | `domain-linkage` | [Well Known DID Configuration][did-config] | [#45](https://github.com/impierce/identity-kit/issues/45) |
| Maintaining a configuration: `entries` reads each JWT entry back unverified (`UnverifiedLinkage`: DID, origin, issuer, validity period), `earliest_expiry`, `remove_origin` | ✅ | `domain-linkage` | [Well Known DID Configuration][did-config] | [#123](https://github.com/impierce/identity-kit/issues/123) |
| A configuration with an empty `linked_dids` is rejected, not taken for an origin that links no DID: `check` and the validators fail with `NoEntries`, deserializing with the deserializer's error carrying it, `fetch_configuration` with `InvalidConfiguration` | ✅ | `domain-linkage` | [Well Known DID Configuration][did-config] | [#142](https://github.com/impierce/identity-kit/issues/142) |

### `linked_vp`: linked presentations

| Feature                                                                                                   | Status | Cargo feature | Specification                    | Issue                                                     |
| --------------------------------------------------------------------------------------------------------- | :----: | ------------- | -------------------------------- | --------------------------------------------------------- |
| `LinkedVerifiablePresentation` service entries: `service` builds one, `services` reads them from a document, invalid entries reported | ✅ | `linked-vp` | [Linked VP][linked-vp] | [#34](https://github.com/impierce/identity-kit/issues/34) |
| `LinkedPresentationBuilder`: a VCDM 1.1 presentation JWT signed by the holder, `iss == sub == holder`, optional `exp`, no `aud` or `nonce` | ✅ | `linked-vp` | [Linked VP][linked-vp] | [#34](https://github.com/impierce/identity-kit/issues/34) |
| `LinkedVpValidator`: holder and `iss` are the linking DID, key under `authentication`, credentials' subject is the holder, the specification's `typ` values accepted | ✅ | `linked-vp` | [Linked VP][linked-vp] | [#34](https://github.com/impierce/identity-kit/issues/34) |
| `LinkedVpValidationOptions::accepted_algorithms` (the presentation JWT alone; the credentials have the list of `credentials`), `with_accepted_algorithms_for_presentation_and_credentials` for one list on both | ✅ | `linked-vp` | [RFC 8725 §3.1][rfc8725], [Linked VP][linked-vp] | |
| `LinkedVpClient`: fetches over an `HttpClient` (HTTPS only), reports per URL; JSON-LD presentations, IPFS and hashlink verification unsupported | ✅ | `linked-vp` | [Linked VP][linked-vp] | [#34](https://github.com/impierce/identity-kit/issues/34) |
| `LinkedVpClient` fetches at most `max_urls` (32 by default) URLs of a document; the rest report `TooManyUrls` without being fetched | ✅ | `linked-vp` | [Linked VP][linked-vp] | [#45](https://github.com/impierce/identity-kit/issues/45) |
| `LinkedPresentationV2Builder`: a VCDM 2.0 presentation secured with VC-JOSE-COSE (`vp+jwt`), credentials enveloped (`application/vc+jwt`, `application/vc+sd-jwt`), `iss == holder`, optional `exp`, no `aud` or `nonce` | ✅ | `linked-vp` | [Linked VP][linked-vp], [VC-JOSE-COSE][vc-jose-cose] | [#168](https://github.com/impierce/identity-kit/issues/168) |
| `LinkedVpValidator::validate_v2`, `decode_v2`, `is_vcdm2`: VCDM 2.0 linked presentations, each envelope failing alone; `validate_any` and `LinkedVpClient` take either form (`LinkedPresentation`) | ✅ | `linked-vp` | [Linked VP][linked-vp], [VC-JOSE-COSE][vc-jose-cose] | [#168](https://github.com/impierce/identity-kit/issues/168) |
| VCDM 1.1 form deprecated for publishing: `LinkedPresentationBuilder`, `LinkedVpValidator::validate`, `decode`, `DecodedLinkedPresentation`; `validate_any` and `LinkedVpClient` still read it | ✅ | `linked-vp` | [Linked VP][linked-vp] | [#168](https://github.com/impierce/identity-kit/issues/168) |
| One malformed entry fails alone: an endpoint URI that is not a URL is listed in `LinkedVpService::invalid_urls` and reported on its own, and a `verifiableCredential` entry that is not a JWT fails as that credential, under its index (`decode` returns one result per entry) | ✅ | `linked-vp` | [Linked VP][linked-vp] | [#145](https://github.com/impierce/identity-kit/issues/145) |

## Tooling and integration

| Feature                                                                        | Status | Cargo feature | Specification                                | Issue                                                     |
| ------------------------------------------------------------------------------ | :----: | ------------- | -------------------------------------------- | --------------------------------------------------------- |
| OpenAPI schemas for the public types                                           |   ✅   | `utoipa`      | [OpenAPI 3.1](https://spec.openapis.org/oas/v3.1.0) | [#14](https://github.com/impierce/identity-kit/issues/14) |
| OpenAPI schemas for `JwsAlgorithm` and the credentials and presentations of `vc`: `Credential`, `Presentation`, `CredentialV2`, `PresentationV2`, `EnvelopedVc`, `EnvelopedVp` |   ✅   | `utoipa`, `vc` | [OpenAPI 3.1](https://spec.openapis.org/oas/v3.1.0), [VCDM 1.1][vcdm11], [VCDM 2.0][vcdm20] | [#122](https://github.com/impierce/identity-kit/issues/122) |
| OpenAPI schemas for `vc::Jwt` and `sd_jwt_vc::SdJwt`: `string` schemas with the compact serialization as a `pattern` | ✅ | `utoipa`, `vc`, `sd-jwt` | [OpenAPI 3.1](https://spec.openapis.org/oas/v3.1.0), [RFC 7515 §7.1][rfc7515], [RFC 9901][rfc9901] | [#160](https://github.com/impierce/identity-kit/issues/160) |
| Re-exported conformance vectors (`vectors`)                                    |   ✅   | `test-vectors` |                                             | [#14](https://github.com/impierce/identity-kit/issues/14) |
| CI proof of the layer boundary (`--no-default-features --features did-key,software` builds) |   ✅   |               |                                              | [#14](https://github.com/impierce/identity-kit/issues/14) |
| `cargo hack --each-feature` and `cargo publish --dry-run` in CI; `cargo-semver-checks` through release-plz | ✅ | |                                        | [#14](https://github.com/impierce/identity-kit/issues/14) |
| A `prelude` per layer                                                          |   ✅   |               |                                              | [#14](https://github.com/impierce/identity-kit/issues/14) |

## Out of scope

Decided in [`DESIGN.md`](DESIGN.md#principles); each would need an ADR to revisit.

- JSON-LD processing and Data Integrity proofs. `@context` is carried as opaque data.
- Vendor-specific key backends (cloud KMS services). They implement `KeyStore` from their own crates.
- A closed enum of DID methods or key backends.

## Standards and specifications

| Specification                                | Body        | Used by                                   |
| -------------------------------------------- | ----------- | ----------------------------------------- |
| [DID Core 1.0][did-core]                     | W3C         | `did`, `methods`                          |
| [DID Resolution][did-resolution]             | W3C         | `did`, `resolver`                         |
| [Controlled Identifiers 1.0][cid]            | W3C         | `did` (verification material types)       |
| [VC Data Model 1.1][vcdm11]                  | W3C         | `vc`, `linked_vp`                         |
| [VC Data Model 2.0][vcdm20]                  | W3C         | `vc`                                      |
| [Securing VCs using JOSE and COSE][vc-jose-cose] | W3C     | `vc` (enveloped credentials), `sd_jwt_vc` (`vc+sd-jwt`) |
| [did:key][did-key]                           | W3C CCG     | `methods::key`                            |
| [did:web][did-web]                           | W3C CCG     | `methods::web`, `domain_linkage`, `linked_vp` |
| [did:jwk][did-jwk]                           | Community   | `methods::jwk`                            |
| [Well Known DID Configuration][did-config]   | DIF         | `domain_linkage`                          |
| [Linked Verifiable Presentation][linked-vp]  | DIF         | `linked_vp`                               |
| [RFC 3986: URI generic syntax][rfc3986]      | IETF        | `did`                                     |
| [RFC 5280: X.509 certificates][rfc5280]      | IETF        | `resolver` (`X509Resolver`, `x509`)       |
| [RFC 7515: JWS][rfc7515]                     | IETF        | `jose`, `keys`                            |
| [RFC 7516: JWE][rfc7516]                     | IETF        | `jose` (`jwe`)                            |
| [RFC 7517: JWK][rfc7517]                     | IETF        | `jose`, `keys::software`                  |
| [RFC 7518: JWA][rfc7518]                     | IETF        | `jose`                                    |
| [RFC 7638: JWK thumbprint][rfc7638]          | IETF        | `jose`                                    |
| [RFC 8037: EdDSA in JOSE][rfc8037]           | IETF        | `jose`                                    |
| [RFC 8725: JWT Best Current Practices][rfc8725] | IETF     | `resolver` (`JwtValidator`), `jose` (`AcceptedAlgorithms`), `vc`, `sd_jwt_vc`, `status_list`, `linked_vp` |
| [RFC 9068: JWT access tokens][rfc9068]       | IETF        | `resolver` (`JwtValidator`)               |
| [RFC 8785: JSON Canonicalization Scheme][rfc8785] | IETF   | `methods::jwk`                            |
| [RFC 8812: secp256k1 in JOSE][rfc8812]       | IETF        | `jose` (`secp256k1`)                      |
| [ISO/IEC 18013-5: mobile driving licence][iso18013-5] | ISO/IEC | `mdoc`                               |
| [RFC 8949: CBOR][rfc8949]                    | IETF        | `mdoc`                                    |
| [RFC 9052: COSE][rfc9052], [RFC 9360: X.509 in COSE][rfc9360] | IETF | `mdoc`                 |
| [RFC 9901: SD-JWT][rfc9901]                  | IETF        | `sd_jwt_vc`                               |
| [RFC 9964: ML-DSA in JOSE][rfc9964]          | IETF        | `jose` (`ml-dsa`), `keys`                 |
| [FIPS 204: ML-DSA][fips204]                  | NIST        | `jose` (`ml-dsa`), `keys`                 |
| [RFC 9881: ML-DSA in X.509][rfc9881]         | IETF        | `jose` (`ml-dsa`), `resolver` (`X509Resolver`, `x509` with `ml-dsa`) |
| [OpenID4VP 1.0][oid4vp]                      | OpenID Foundation | `vc` (`ClaimPath`), `jose` (`jwe`), `resolver` (`X509Certificate`, `x509`) |
| [SD-JWT VC][sd-jwt-vc]                       | IETF draft  | `sd_jwt_vc`                               |
| [Token Status List][status-list] (draft 21)  | IETF draft  | `status_list`                             |
| [OpenID4VC High Assurance Interoperability Profile 1.0][haip] | OpenID Foundation | `resolver` (`X509Resolver`, `X509Certificate`, `x509`), `jose` (`CertifiedSigner`; `CompactJwe`, `jwe`), `sd_jwt_vc` (`KeyBindingPolicy`) |
| [PKCS #11 v3.1][pkcs11]                      | OASIS       | `keys::pkcs11`                            |
| [multicodec][multicodec], [multibase][multibase] | Multiformats | `methods::key`                        |

[did-core]: https://www.w3.org/TR/did-core/
[did-resolution]: https://www.w3.org/TR/did-resolution/
[cid]: https://www.w3.org/TR/cid-1.0/
[vcdm11]: https://www.w3.org/TR/vc-data-model/
[vcdm11-jwt]: https://www.w3.org/TR/vc-data-model/#json-web-token
[vcdm20]: https://www.w3.org/TR/vc-data-model-2.0/
[vc-jose-cose]: https://www.w3.org/TR/vc-jose-cose/
[did-key]: https://w3c-ccg.github.io/did-key-spec/
[did-web]: https://w3c-ccg.github.io/did-method-web/
[did-jwk]: https://github.com/quartzjer/did-jwk/blob/main/spec.md
[did-config]: https://identity.foundation/.well-known/resources/did-configuration/
[linked-vp]: https://identity.foundation/linked-vp/spec/v1.0.0/
[rfc3986]: https://www.rfc-editor.org/rfc/rfc3986
[rfc5280]: https://www.rfc-editor.org/rfc/rfc5280
[rfc7515]: https://www.rfc-editor.org/rfc/rfc7515
[rfc7516]: https://www.rfc-editor.org/rfc/rfc7516
[rfc7517]: https://www.rfc-editor.org/rfc/rfc7517
[rfc7518]: https://www.rfc-editor.org/rfc/rfc7518
[rfc7638]: https://www.rfc-editor.org/rfc/rfc7638
[rfc8037]: https://www.rfc-editor.org/rfc/rfc8037
[rfc8785]: https://www.rfc-editor.org/rfc/rfc8785
[rfc8812]: https://www.rfc-editor.org/rfc/rfc8812
[iso18013-5]: https://www.iso.org/standard/69084.html
[rfc8949]: https://www.rfc-editor.org/rfc/rfc8949
[rfc9052]: https://www.rfc-editor.org/rfc/rfc9052
[rfc9360]: https://www.rfc-editor.org/rfc/rfc9360
[rfc9901]: https://www.rfc-editor.org/rfc/rfc9901
[rfc9964]: https://www.rfc-editor.org/rfc/rfc9964
[fips204]: https://csrc.nist.gov/pubs/fips/204/final
[rfc9881]: https://www.rfc-editor.org/rfc/rfc9881
[sd-jwt-vc]: https://datatracker.ietf.org/doc/draft-ietf-oauth-sd-jwt-vc/
[haip]: https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html
[status-list]: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21
[rfc3339]: https://www.rfc-editor.org/rfc/rfc3339
[rfc7519]: https://www.rfc-editor.org/rfc/rfc7519
[rfc7800]: https://www.rfc-editor.org/rfc/rfc7800
[rfc8725]: https://www.rfc-editor.org/rfc/rfc8725
[rfc9068]: https://www.rfc-editor.org/rfc/rfc9068
[siopv2]: https://openid.net/specs/openid-connect-self-issued-v2-1_0.html
[oid4vp]: https://openid.net/specs/openid-4-verifiable-presentations-1_0.html
[pkcs11]: https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.1/pkcs11-spec-v3.1.html
[multicodec]: https://github.com/multiformats/multicodec
[multibase]: https://github.com/multiformats/multibase
