# IdentityKit: Design

`identity-kit` is a Rust library for decentralized identifiers (DIDs), key management behind a
pluggable key store, and JWT-based verifiable credentials. It is published as **one crate** with
Cargo features. Consumers today are `impierce/openid4vc` and `impierce/ssi-agent` (UniCore); it
replaces their use of the `identity_*` crates, Stronghold, spruceid `ssi-*`/`did-*` and `did-key`.

This document describes the target architecture. Parts of it are planned rather than
implemented; [`FEATURES.md`](FEATURES.md) tracks the status of each feature and its issue.

## Principles

1. **One crate, two layers, hard boundary.** Lower layer: `did`, `jose`, `keys`, `identity`,
   `resolver`, `methods`. Upper layer: `vc`, `sd_jwt_vc`, `mdoc`, `status_list`, `domain_linkage`,
   `linked_vp`. Lower modules never import upper ones. The upper modules are feature-gated so CI can prove the boundary
   (see Conformance).
2. **Traits, not enums, for extension points.** A DID method implements `DidResolver` and/or
   `DidProducer` and declares `MethodCapabilities`. A key backend implements `KeyStore` and declares
   `KeyStoreCapabilities`. Adding either is a new module behind a feature plus registration; no
   `match` over a closed enum anywhere in the library.
3. **JWT/JWS and SD-JWT, JWE for encrypted responses, and mdoc.** No JSON-LD processing, no Data
   Integrity proofs. `@context` is carried as data. A JWS is compact, or in the JWS JSON
   Serialization where one payload needs several signatures (ADR 0014). JWE is what HAIP requires of an encrypted
   response and no more: ECDH-ES on P-256 with AES-GCM, compact serialization (ADR 0009). CBOR and
   COSE are what an mdoc needs and no more (ADR 0016).
4. **The key store is shaped by remote signers.** Opaque key ids, one algorithm per key, optional
   key generation, declared algorithm support, JWS-ready signatures. A KMS or HSM is the design
   target; in-memory and file-based software keys are the development backends. The crate ships
   vendor-neutral backends only; vendor-specific ones (cloud KMS services) live in their own crates
   and implement `KeyStore`.
5. **Specification conformance is the test oracle.** W3C and method test vectors, RFC JOSE vectors,
   one behavioural suite every key backend must pass, determinism tests. No fixtures of any other
   library's output.
6. **Publishable from day one.** No git or path dependencies. `cargo publish --dry-run` runs on
   every PR. Small, maintained building blocks only: RustCrypto (`ed25519-dalek`, `p256`, `k256`,
   `rsa`, `sha2`), `jsonwebtoken`, `multibase`, `unsigned-varint`, `url`, `serde_json`, `indexmap`,
   `miniz_oxide`, `getrandom`, `cryptoki`. SD-JWT itself is implemented in this crate (ADR 0005), and so is
   mdoc with its CBOR and COSE (ADR 0016).
7. **Developer experience.** A `prelude` per layer (`prelude` for the lower layer,
   `prelude::credentials` for the upper); docs.rs built with `all-features` and `doc_cfg`;
   `unsafe_code = "forbid"` in the `[lints.rust]` of every package (the crate, `fuzz/` and
   `xtask/`); a rolling six-month MSRV; one `CHANGELOG.md`; `release-plz`.
8. **Extension points are defined here.** A data type lives with the specification that defines
   it (DID Core, JOSE, VC, SD-JWT here; OpenID types in `openid4vc`), but a trait a consumer
   implements is always defined in this crate, even when the need comes from an OpenID flow.
   Protocol crates consume `Identity`, `KeyResolver` and `StatusCheck`; they never define an
   extension point of their own (ADR 0006).

## Layout

```
identity-kit/
├── Cargo.toml                 # workspace
├── identity-kit/              # the published crate; lib name `identity_kit`
│   └── src/
│       ├── did/               # Did, DidUrl, DidMethod, DidDocument, VerificationMethod, Service, resolution metadata
│       ├── jose/              # Jwk, JwsAlgorithm, JwsVerifier, compact JWS encode/decode, JWS JSON Serialization, JwtClaims, compact JWE (`jwe`)
│       ├── keys/              # KeyStore, KeySigner, KeyId, KeySpec; backends in_memory, software, pkcs11
│       ├── identity/          # Identity, IdentityKind, Identifier, KeyStoreIdentity
│       ├── resolver/          # DidResolver, DidProducer, MethodCapabilities, Resolver, DocumentCache, dereferencing, KeyReference, KeyResolver
│       ├── methods/           # key, jwk, web
│       ├── vc/                # [vc] Jwt, Credential, Presentation, CredentialV2, EnvelopedVc, ClaimPath, validation
│       ├── sd_jwt_vc/         # [sd-jwt] SD-JWT (RFC 9901), SD-JWT VC, type metadata, validator
│       ├── mdoc/             # [mdoc] ISO/IEC 18013-5 mobile documents: CBOR, COSE_Sign1, builder, device response, validator
│       ├── status_list/       # [status-list] Token Status List: status claim, list, token, StatusListCheck
│       ├── domain_linkage/    # [domain-linkage] DID configuration resource builder and validator
│       └── linked_vp/         # [linked-vp] linked presentation services, builder, fetcher and validator
├── xtask/                     # publish = false: release checks, vector regeneration, key CLI
└── examples/                  # publish = false
```

## Features

All additive. CI runs `cargo hack --each-feature` and the no-default-features build.

| Feature              | Default | Pulls in                                                      |
| -------------------- | ------- | ------------------------------------------------------------- |
| `did-key`, `did-jwk` | on      | nothing: `bs58` and the multicodec header are always compiled in `jose` (ADR 0003) |
| `did-web`            | on      | nothing; the method works over any injected `HttpClient`      |
| `reqwest`            | on      | `reqwest` with `rustls`, `ring` and gzip decoding: the hardened default `HttpClient` for `did:web` (implies `did-web`) |
| `local-network` | off  | Development and tests only: `ReqwestClient::builder` opt-ins for loopback and private addresses (implies `reqwest`) |
| `secp256k1`          | on      | `k256`                                                        |
| `rsa`                | off     | `rsa`                                                         |
| `ml-dsa`             | on      | `ml-dsa`, `shake`, `spki`; ML-DSA-44/65/87 and `AKP` keys (RFC 9964) and their `SubjectPublicKeyInfo` (RFC 9881), signing in the software stores; with `x509`, ML-DSA certificates in an `x5c` chain |
| `in-memory`          | off     | test and development key store                                |
| `software`           | on      | `zeroize`; JWK-file key store                                 |
| `pkcs11`             | off     | `cryptoki`; `tokio` (`rt`) for the blocking pool; PKCS#11 key store |
| `vc`                 | on      | `time` (`formatting`, `parsing`, `std` only) behind `vc::Timestamp`; W3C VC/VP JWT profile and validators |
| `status-list`        | on      | `miniz_oxide` (the compressed list); the Token Status List for JWT and SD-JWT credentials; implies `vc` |
| `sd-jwt`             | on      | `getrandom` (salts); implies `vc` and `status-list`           |
| `mdoc`               | off     | `getrandom` (salts); implies `vc`, `status-list` and `x509`   |
| `domain-linkage`     | on      | implies `vc` and `did-web` (for `HttpClient`)                 |
| `linked-vp`          | on      | implies `vc` and `did-web` (for `HttpClient`)                 |
| `jwks`               | off     | implies `did-web` (for `HttpClient`); `JwksResolver` over JWT VC issuer metadata |
| `x509`               | off     | `rustls-webpki` (with `ring`), `rustls-pki-types`, `x509-cert`; `X509Resolver` for `x5c` certificate chains and `X509Certificate` |
| `jwe`                | off     | `aes-gcm`, `getrandom`, `p256`'s `ecdh`; `CompactJwe` with ECDH-ES on P-256 and AES-GCM (ADR 0009) |
| `utoipa`             | off     | `utoipa`; OpenAPI schemas for `DidDocument`, `VerificationMethod`, `Service`, `Jwk`, `JwsAlgorithm`, the VCDM 1.1 and 2.0 credentials and presentations (`Credential`, `Presentation`, `CredentialV2`, `PresentationV2`, `EnvelopedVc`, `EnvelopedVp`), `DomainLinkageConfiguration`, `ClaimPath`, `Jwt`, `SdJwt`, `TypeMetadata` and `StatusType` |
| `test-vectors`       | off     | nothing; `keys::testsuite` and `vectors`, the specification vectors the tests run against |

## `did` module

Pure data: no I/O, no async, no crypto. Typed core properties plus open extension properties
(`properties: IndexMap<String, Value>`, insertion-ordered so output is deterministic).

```rust
pub struct Did(String);                       // validated on construction; serde as string
impl Did {
    pub fn parse(s: &str) -> Result<Self, DidError>;
    pub fn method(&self) -> &str;             // "web"
    pub fn method_specific_id(&self) -> &str; // "example.org%3A8443"
    pub fn to_url(&self) -> DidUrl;
    pub fn join(&self, fragment_or_path: &str) -> Result<DidUrl, DidError>;
}
pub struct DidUrl { did: Did, path: Option<String>, query: Option<String>, fragment: Option<String> }
pub struct DidMethod { name: String, namespace: Option<String> }  // did:demo, did:demo:dev; `matches(&Did)`; serde as string

pub struct DidDocument {
    pub context: Option<Context>,             // "@context", carried verbatim
    pub id: Did,
    pub also_known_as: Vec<Url>,
    pub controller: Option<OneOrMany<Did>>,
    pub verification_method: Vec<VerificationMethod>,
    pub authentication: Vec<MethodRef>,
    pub assertion_method: Vec<MethodRef>,
    pub key_agreement: Vec<MethodRef>,
    pub capability_invocation: Vec<MethodRef>,
    pub capability_delegation: Vec<MethodRef>,
    pub service: Vec<Service>,
    pub properties: IndexMap<String, Value>,  // flattened extension properties
}
pub enum MethodRef { Reference(DidUrl), Embedded(Box<VerificationMethod>) }
pub struct VerificationMethod { id: DidUrl, controller: Did, r#type: MethodType, material: VerificationMaterial, properties }
pub enum VerificationMaterial { PublicKeyJwk(Jwk), PublicKeyMultibase(String) }
pub struct MethodType(String);               // constants JSON_WEB_KEY_2020, JSON_WEB_KEY, MULTIKEY
pub struct Service { id: DidUrl, r#type: OneOrMany<String>, service_endpoint: ServiceEndpoint, properties }
pub enum ServiceEndpoint { Uri(Url), Set(IndexSet<Url>), Map(IndexMap<String, Value>) }
pub enum VerificationRelationship { Authentication, AssertionMethod, KeyAgreement, CapabilityInvocation, CapabilityDelegation }
```

Operations on `DidDocument`: `builder()`, `insert_verification_method(method, relationships)`,
`remove_verification_method`, `attach_relationship`, `detach_relationship`, `insert_service`,
`remove_service`, `service`, `resolve_verification_method(&DidUrl, Option<VerificationRelationship>)`
(fragment-only references resolve against `id`), `map_dids(FnMut(Did) -> Did)`.

Resolution types follow the W3C DID Resolution specification: `ResolutionResult { document,
document_metadata, resolution_metadata }`, `DocumentMetadata`, `ResolutionMetadata`, and
`ResolutionError`. The error is a `ResolutionErrorKind` keyword (`invalidDid`, `notFound`,
`methodNotSupported`, `representationNotSupported`, `invalidDidDocument`, `internalError`, or any
other) plus an optional human-readable detail and an optional `source()`, the way
`std::io::Error` pairs an `ErrorKind` with a cause. Only the keyword is serialized and compared;
the detail and source tell a refused URL, a timeout, an HTTP `500` and a malformed body apart in
logs. RFC 9457 problem details, which the DID Resolution draft now prefers, map onto the same
three parts.

The other error types follow the same rule: an error caused by another error keeps it as its
`source()`, typed where the type is already part of the API (`serde_json::Error`,
`jsonwebtoken::errors::Error`, this crate's own errors) and boxed otherwise, instead of
formatting it into a string. The message still ends with the cause's, so nothing is lost for
logs, and a caller can walk the chain or downcast instead of matching on text. A variant that
an extension point's implementor builds (`ProduceError::UnsupportedKey` and `InvalidParams`,
`KeyStoreError::InvalidKey`) has a constructor for the case without a cause, so a `DidProducer`
or `KeyStore` outside the crate need not spell out `source: None`.

Serialization: empty arrays and `None` are omitted; `Did`, `DidUrl` serialize as strings;
`Service.type` is a string when single; `@context` is emitted first.

## `jose` module

```rust
pub struct Jwk { .. }                          // RFC 7517; private params never in Debug/Display
impl Jwk {
    pub fn thumbprint_sha256(&self) -> String;   // RFC 7638
    pub fn public(&self) -> Jwk;
    pub fn to_decoding_key(&self) -> Result<jsonwebtoken::DecodingKey>;
    pub fn from_spki_der(hint: KeyType, der: &[u8]) -> Result<Jwk>;   // what KMS/HSM backends return
    pub fn from_pkcs1_der(der: &[u8]) -> Result<Jwk>;   // RSA `RSAPublicKey` (RFC 8017 A.1.1), what some vaults return
    pub fn to_pkcs1_der(&self) -> Result<Vec<u8>>;      // the same parser `rsa-pub` Multikeys use
}
pub enum JwsAlgorithm { EdDSA, ES256, ES256K, ES384, RS256, PS256, MlDsa44, MlDsa65, MlDsa87 }  // From/TryFrom jsonwebtoken::Algorithm
impl JwsAlgorithm { pub const fn jwk_type(self) -> (&'static str, Option<&'static str>); }  // the one alg → `kty`/`crv` mapping
pub struct AcceptedAlgorithms(..);  // any() (the default) | only(algs), empty accepts none; From<[JwsAlgorithm; N]>, <&[JwsAlgorithm]>, <Vec<JwsAlgorithm>>, none for Option; accepts(alg): what a validator asks once it has decoded a header, before it reads the payload or resolves a key
pub trait JwsVerifier: Send + Sync {
    fn verify(&self, alg: JwsAlgorithm, signing_input: &[u8], signature: &[u8], key: &Jwk) -> Result<(), VerificationError>;
}
pub struct DefaultVerifier;                    // ed25519-dalek, p256, k256 (secp256k1), rsa (rsa), ml-dsa (ml-dsa)
pub fn ml_dsa_external_mu(key: &Jwk, message: &[u8]) -> Result<[u8; 64]>;  // the μ remote signers sign (AWS KMS `EXTERNAL_MU`)
pub struct CompactJws { .. }                   // decode(token); header(), kid(), alg(), signing_input(), payload(), signature(), claims::<T>() (unverified)
pub async fn encode_compact(header: &Header, payload: &[u8], signer: &dyn Signer) -> Result<String>;
pub struct JsonJws { .. }                      // parse(json), general or flattened (RFC 7515 §7.2), at most MAX_SIGNATURES; payload(), signatures(), remove_signature(i); Display, Serialize
pub struct JsonSignature { .. }                // protected_header(), unprotected_header(), alg(), protected_kid(), unprotected_kid(), signature(); decode() -> CompactJws (protected header), to_compact() (none unprotected)
pub async fn encode_json(payload: &[u8], signers: &[(&JwsHeader, &dyn Signer)]) -> Result<JsonJws>;  // one payload, one signature per signer
#[async_trait] pub trait Signer: Send + Sync { fn alg(&self) -> JwsAlgorithm; fn kid(&self) -> Option<&str>; async fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>>; }
pub struct JwtClaims { iss, sub, aud: Option<OneOrMany<String>>, exp, nbf, iat, jti, additional }  // RFC 7519 registered claims; re-exported from `vc` (ADR 0006)
pub enum OneOrMany<T> { One(T), Many(Vec<T>) }  // `aud`; DID Core `controller` and service `type`; re-exported from `did`
```

`jsonwebtoken` has no ES256K; sign and verify it with `k256` directly. ECDSA signatures are always
the JWS raw `r || s` form at the trait boundary.

ML-DSA (RFC 9964) is pure ML-DSA with the empty context string, never HashML-DSA. Its key is an
`AKP` JWK: `alg` names the parameter set, `pub` the public key, `priv` the 32-byte seed.
`from_spki_der(KeyType::Akp, ..)` reads a KMS key's `SubjectPublicKeyInfo` and takes the parameter
set from its RFC 9881 algorithm OID. A remote signer that caps the message size signs the external μ of the signing input; the `KeyStore` trait
stays as it is, and a remote store calls `ml_dsa_external_mu` inside its own `sign`. `did:key` and
`did:jwk` refuse `AKP` keys as too long and say so in `MethodCapabilities::refused_key_types`, so
`KeyStoreIdentity` never offers or generates ML-DSA keys for them; `did:web` carries them (ADR 0012).

With `jwe` (ADR 0009), the compact JWE of an encrypted response (OpenID4VP §8.3, HAIP §5):

```rust
pub enum JweAlgorithm { EcdhEs }                // Direct Key Agreement, Concat KDF over SHA-256
pub enum JweEncryption { A128Gcm, A256Gcm }
pub struct JweHeader { alg, enc, kid, typ, cty, epk: Option<Jwk>, apu, apv, crit, additional }
pub struct CompactJwe { .. }                    // decode(token); encrypt(header, plaintext, recipient: &Jwk); async decrypt(&impl JweDecrypter)
#[async_trait] pub trait JweDecrypter: Send + Sync { async fn shared_secret(&self, epk: &Jwk) -> Result<Zeroizing<Vec<u8>>, JweError>; }
pub struct EcdhKey { .. }                       // P-256 in memory: generate, public_jwk (use enc, alg ECDH-ES), to_jwk/from_jwk
```

Decoding refuses an unsupported `alg` or `enc`, `crit`, `zip`, a non-empty JWE Encrypted Key, an
`epk` that is not a public P-256 point, and IVs and tags of other than the AES-GCM lengths; a tag
that does not verify is one error. Encryption takes the `kid` of the recipient's key, requires its
`alg` (OpenID4VP §8.3), and refuses a key whose `alg`, `use` or `key_ops` do not fit or that
carries private parameters.

## `keys` module

Designed for remote signers first:

- Keys are referenced by an opaque `KeyId` (a name, a PKCS#11 label, a cloud KMS key ARN).
- Private keys never leave the backend; `sign` is remote and async.
- Generation is optional: a KMS or HSM is usually provisioned out of band.
- One algorithm per key. Backends declare which algorithms they support (PKCS#11: Ed25519, ECDSA,
  RSA depending on the module; the in-memory and software stores: EdDSA, ES256, ES256K and
  ML-DSA-44/65/87, each behind its feature).
- Backends convert their native signature encoding (such as DER-encoded ECDSA) to raw `r || s`.
- Callers cache public keys; a round trip per `kid` lookup is unacceptable.

```rust
pub struct KeyId(String);
pub enum KeyType { Ed25519, P256, Secp256k1, Rsa2048, Rsa4096, Akp }  // for_algorithm(alg): the smallest that fits
pub struct KeySpec { key_type: KeyType, alg: JwsAlgorithm, label: Option<String> }
pub struct KeyStoreCapabilities { can_generate: bool, can_delete: bool, remote: bool, algorithms: Vec<JwsAlgorithm> }

#[async_trait]
pub trait KeyStore: Send + Sync {
    fn capabilities(&self) -> KeyStoreCapabilities;
    async fn public_jwk(&self, key: &KeyId) -> Result<Jwk, KeyStoreError>;
    async fn sign(&self, key: &KeyId, alg: JwsAlgorithm, data: &[u8]) -> Result<Vec<u8>, KeyStoreError>;
    async fn exists(&self, key: &KeyId) -> Result<bool, KeyStoreError>;
    async fn generate(&self, spec: KeySpec) -> Result<KeyId, KeyStoreError> { Err(KeyStoreError::Unsupported("generate")) }
    async fn delete(&self, key: &KeyId) -> Result<(), KeyStoreError> { Err(KeyStoreError::Unsupported("delete")) }
}
pub struct KeySigner<S> { store: S, key: KeyId, alg: JwsAlgorithm, public: Jwk }  // S: KeyStore (&T, Arc<dyn KeyStore>, ..); implements jose::Signer
```

Backends: `InMemoryKeyStore` (`in-memory`; optional deterministic seed for fixtures),
`SoftwareKeyStore` (`software`; private JWK set file, permission check, `zeroize`, atomic write on
generate), `Pkcs11KeyStore` (`pkcs11`). `keys::testsuite`
(`test-vectors`) runs one behavioural suite against every backend.

## `identity` module

The signing party: which identifiers it controls and the keys that sign for them. Protocols
negotiate the kind of identifier and the algorithm; the identity answers for the chosen pair.

```rust
pub enum IdentityKind { Did(DidMethod), JwkThumbprint }       // what the other side accepts
pub enum Identifier { Did(Did), JwkThumbprint(String) }      // Display: the `iss`/`sub` value
#[async_trait]
pub trait Identity: Send + Sync {
    fn capabilities(&self) -> Vec<(IdentityKind, JwsAlgorithm)>;
    async fn identifier(&self, kind: &IdentityKind, alg: JwsAlgorithm) -> Result<Identifier, IdentityError>;
    async fn public_jwk(&self, kind: &IdentityKind, alg: JwsAlgorithm) -> Result<Jwk, IdentityError>;
    async fn signer(&self, kind: &IdentityKind, alg: JwsAlgorithm) -> Result<Box<dyn Signer + '_>, IdentityError>;
}
pub struct KeyStoreIdentity { .. }   // over any KeyStore + DidProducers; bind(kind, alg, key), bind_did_url(..); generate_missing(bool), off by default
```

- For a DID the signer's `kid()` is the absolute verification-method URL; for a thumbprint it is
  `None` and the caller puts `public_jwk` in the header or `cnf`.
- No external-signer hook: a remote or hardware signer is a `KeyStore`.
- `KeyStoreIdentity` is vendor-agnostic; a KMS crate that implements `KeyStore` needs no glue.
  It binds existing keys and generates on first use only when asked (ADR 0006).
- What `KeyStoreIdentity` publishes, in a DID it derives and from `public_jwk`, is the key's
  required members, the store's `alg` and the RFC 7638 thumbprint as `kid`: never the store's
  own key id (a label, a cloud key ARN), and the same `did:jwk` in every store that gives the
  key the same `alg`.

## `resolver` and `methods`

```rust
#[async_trait]
pub trait DidResolver: Send + Sync {
    fn method(&self) -> &'static str;
    async fn resolve(&self, did: &Did, options: &ResolutionOptions) -> Result<ResolutionResult, ResolutionError>;
}
#[async_trait]
pub trait DidProducer: Send + Sync {
    type Params: Send;
    fn method(&self) -> &'static str;
    fn capabilities(&self) -> MethodCapabilities;  // updatable, hosting: Embedded | Web | Registry, single_key, fixed_fragment
    async fn produce(&self, keys: &[Jwk], params: Self::Params) -> Result<DidDocument, ProduceError>;
}
pub struct Resolver { .. }   // ResolverBuilder: .with(resolver) .cache(ttl); resolve, resolve_document, dereference, resolve_public_key

#[non_exhaustive]
pub enum KeyReference { DidUrl(DidUrl), Jwk(Jwk), X509Chain(Vec<Vec<u8>>), Jwks { issuer: Url, kid: String }, Jku { url: Url, kid: Option<String> } }
impl KeyReference {
    pub fn from_jws(jws: &CompactJws, iss: Option<&str>) -> Result<Self, KeyReferenceError>;          // the first candidate
    pub fn candidates(jws: &CompactJws, iss: Option<&str>) -> Result<Vec<Self>, KeyReferenceError>;   // `kid` DID URL; `#frag` + DID `iss`; `x5c`; `kid` + HTTPS `iss`; `jwk`; `jku`
    pub fn header_candidates(header: &JwsHeader, iss: Option<&str>) -> Result<Vec<Self>, KeyReferenceError>;  // the same, for a header that is not of a compact JWS
}
pub enum KeyRole { Issuer, Subject }                    // assertionMethod / authentication for a DID
#[async_trait]
pub trait KeyResolver: Send + Sync {
    async fn resolve_key(&self, key: &KeyReference, role: KeyRole) -> Result<Jwk, KeyResolutionError>;   // Unsupported(reference) when it cannot
    async fn resolve_key_at(&self, key: &KeyReference, role: KeyRole, now: i64) -> Result<Jwk, KeyResolutionError>;   // provided: `resolve_key`; at the validation time
    async fn resolve_key_and_path_at(&self, key: &KeyReference, role: KeyRole, now: i64) -> Result<ResolvedKey, KeyResolutionError>;   // provided: `resolve_key_at` without a path; what the validators call; the key with the `IssuerPath` (CA names, trust anchor) an `x5c` chain validated along
}
pub struct CompositeKeyResolver(..);   // first resolver that does not answer Unsupported
// in the crate: Resolver (DidUrl), DocumentKeyResolver (DidUrl, over documents supplied by the caller), JwkResolver (Jwk by value), JwksResolver<C: HttpClient> (Jwks, feature `jwks`), X509Resolver (X509Chain, feature `x509`)

pub struct X509Resolver { .. }      // new(anchors: DER), from_pem; with_pinned(leaves: DER), with_pinned_pem; validate(chain, now) -> Jwk
pub struct X509Certificate { .. }   // from_der; subject, issuer, dns_names, uris, not_before, not_after, key identifiers, sha256_thumbprint, public_key, binds(iss); chain_matches_authority_key_identifiers(chain, aki)

pub struct JwtValidator<R: KeyResolver, V: JwsVerifier = DefaultVerifier> { .. }   // validate, validate_as::<T>
pub struct JwtValidationOptions { algorithms, typ, issuer, audience, role, issuer_binding, required_claims, now: Option<i64>, leeway }
```

- `jose::multikey`: the multicodec table (`ed25519-pub 0xed`, `p256-pub 0x1200`, `secp256k1-pub
  0xe7`, `rsa-pub 0x1205`, `x25519-pub 0xec`) and base58btc multibase (`z`) as
  `Jwk::from_multikey`/`Jwk::to_multikey`, so `publicKeyMultibase` material dereferences to a JWK
  for any method.
- `methods::key`: did:key v0.9 Document Creation Algorithm; one `Multikey` method (default) or
  `JsonWebKey` method, fragment equal to the method-specific id, optional X25519 key agreement
  derived from Ed25519; the `publicKeyFormat` and `enableEncryptionKeyDerivation` resolution
  options (ADR 0003).
- `methods::jwk`: `base64url(JWK)` as method-specific id; fragment `#0`; relationships follow `use`.
- `methods::web`: `did_from_url(&Url)`/`did_from_origin(&Url)` (reject IP hosts, credentials,
  queries and fragments; encode a non-default port as `%3A<port>`), DID to document URL mapping
  (`https://host[:port]/.well-known/did.json` when no path segments, else
  `https://host[:port]/<segments>/did.json`), resolver over an injected `HttpClient` trait
  (`ReqwestClient` default: HTTPS only, no redirects (a 3xx comes back with its `Location` for
  a caller that follows it through the client again), 1 MiB limit counted after gzip decoding,
  public addresses only, no proxy, since a proxy resolves the host itself; `from_client` wraps
  an application's own client, proxy included, whose address checks are then the
  application's; `get_accepting` sends an `Accept` header),
  producer taking the document URL and setting `@context` to `["https://www.w3.org/ns/did/v1",
  "https://w3id.org/security/suites/jws-2020/v1"]`. For development and tests only, the
  `local-network` feature adds `ReqwestClient::builder` with
  `dangerous_allow_loopback` and `dangerous_allow_private_network`: the host is resolved first,
  plain `http` is used only when every address is in an allowed range, the connection is pinned
  to the checked addresses, and link-local and the other non-public ranges stay refused. The
  fetch helpers over `HttpClient` (`domain_linkage::fetch_configuration`,
  `LinkedVpClient::fetch`, `JwksResolver`, the status list redirects) refuse a URL that is not
  `https` without sending a request, unless it is `http` and `HttpClient::allows_plain_http`
  says yes: `false` by default, `true` for a `ReqwestClient` from the builder with a local range
  allowed, which then still refuses an `http` host with a public address. `did_from_url` stays
  `https`-only, as the `did:web` method defines the mapping.
- Key references (ADR 0006): a token names its key in one of several ways and `KeyReference`
  captures which; `from_jws` applies a fixed precedence, `sd_jwt_vc` builds one from `cnf`
  (`jwk`, `kid` as an absolute DID URL, `jku`). Resolving a reference says nothing about
  trust: after the signature verifies, a validator checks that the key belongs to the claimed
  party (the DID of a DID URL; `did:jwk` or the RFC 7638 thumbprint of a key by value; the
  issuer URL of a JWKS; no party, or an `https` URL whose host is a `dNSName` of the first
  certificate, for a certificate chain). A token can carry several references, and the verifier's
  policy picks the mechanism (SD-JWT VC §3.5): `candidates` lists them all and a validator
  takes the first its resolver handles, so the configured resolvers are the policy. Per Issuer,
  a `PolicyKeyResolver` applies an `IssuerKeyPolicy` (ADR 0010): the validators ask through
  `KeyResolver::resolve_key_for` with the token's `iss` in a `KeyRequest`, the policy names the
  resolver allowed for that Issuer and reference or refuses it, and a refused reference is
  passed over to the next. `IssuerPolicy` is the table the crate ships: an HTTPS Issuer held
  to its key set or to chains under its own trust anchors, a DID Issuer to its document, a
  token without `iss` placed by the DNS names of its leaf certificate, holder keys and
  unlisted Issuers refused unless a resolver is given for them. `Jku` is in the enum and
  resolves to `Unsupported` until implemented.
- X.509 (`x509`, ADR 0008): `X509Resolver` resolves the `x5c` chain of a token to the key of
  its first certificate, for the *Inline X.509 Certificates* mechanism of SD-JWT VC §3.5 that
  HAIP 1.0 mandates (§6.1.1 for SD-JWT VCs, §6.1 for Status List Tokens). The application
  supplies the trust anchors, CA certificates only. `rustls-webpki` builds and validates the
  path (RFC 5280 §6) at the validation time, which the validators pass through
  `KeyResolver::resolve_key_at`; the resolver adds HAIP's rule that the signing
  certificate is not self-signed, the validity of the anchor itself, `keyUsage` (`keyCertSign`
  for a CA, `digitalSignature` or `nonRepudiation` for the leaf) and a 2048-bit floor for RSA.
  A `keyUsage` is read as DER: one with a bit set among its unused bits or after
  `decipherOnly` is refused (ADR 0013). The resolver names the signature algorithms it
  hands `rustls-webpki` one by one, so the accepted set does not depend on the backends
  enabled in `rustls-webpki`. Revocation and certificate policies are
  not checked, and any extended key usage is accepted. The issuer of such a token is the
  subject of the first certificate, read with `X509Certificate`; `iss` is optional for an
  SD-JWT VC signed this way and binds only as an `https` URL whose host is a `dNSName` of that
  certificate, never as a DID. An issuer signs
  with `jose::CertifiedSigner`, which carries its chain (`Signer::x5c`) into the `x5c` header
  that `JwsHeader::for_signer` writes. A Wallet answers an `aki` trusted authorities query
  (OpenID4VP §6.1.1.1, required by HAIP §5) with
  `X509Certificate::chain_matches_authority_key_identifiers`: a chain matches when the
  Authority Key Identifier of any of its certificates equals one of the query's base64url
  values. It reads the chain without validating it; the DCQL query itself stays with the
  protocol library. With `ml-dsa`, a certificate may carry an ML-DSA key and be signed with
  ML-DSA as RFC 9881 has it (ADR 0013): `rustls-webpki` verifies those signatures with
  algorithms the resolver hands it, which use the `ml-dsa` crate, so no second backend comes
  in. The leaf's key resolves to an `AKP` JWK, a path may mix ML-DSA with the other
  algorithms, and an ML-DSA key whose `keyUsage` encrypts or establishes keys is refused
  (RFC 9881 §5): in a chain as any other path error, in a trust anchor with
  `X509Error::TrustAnchorKeyUsage`. Beside its trust anchors, or without any, an application
  pins end-entity certificates it trusts for themselves (ADR 0015): a chain whose leaf is a
  pinned certificate, octet for octet, validates without a path to a trust anchor and
  although it is self-signed, still within its validity period; a pin is refused when it is a
  CA certificate, when its `keyUsage` does not allow signing a token, or when its key is of a
  kind no token is verified with or does not decode. HAIP forbids a self-signed signing certificate, so a HAIP
  deployment pins none. A pin applies to every token its resolver validates; an
  `IssuerPolicy` entry with a resolver of its own holds it to one Issuer.
- Plain JWTs: `JwtValidator` validates a JWT that is not a credential (an OAuth 2.0 access
  token, RFC 9068) per RFC 7519 §7.2 and RFC 8725: an `alg` allow-list, the expected `typ`
  (case-insensitive, `application/` optional), the signature under the key the
  `KeyReference` names, the key bound to `iss` unless the options waive it for a resolver of
  trusted keys (`IssuerBinding::Any`), the expected `iss` and `aud`, `exp`/`nbf`/`iat` against
  an injectable clock in `NumericDate` seconds (the lower layer has no date-time crate) with a
  leeway, and required claims. It lives in `resolver` because it needs `KeyResolver`.

## Upper layer

- `vc` (`vc`): `Jwt` newtype; `JwtClaims` re-exported from `jose`, with its `Timestamp` conversions;
  `Credential`/`Presentation` for the VCDM 1.1 JWT profile, built with `new` and `with_*`
  setters, checked on deserialization, with `to_jwt_claims`/`from_jwt_claims`
  (`iss`/`sub`/`jti`/`nbf`/`exp` mapping, a claim and its property must agree), deprecated
  outside domain linkage through deprecated aliases (ADR 0007);
  `CredentialV2`/`PresentationV2` as VC-JOSE-COSE JWT payloads (`typ: vc+jwt`/`vp+jwt`) and
  `EnvelopedVc`/`EnvelopedVp` over `data:` URLs; `vc::Timestamp` timestamps (ADR 0011), serialized
  RFC 3339 in UTC; `vc::validation` with `JwtCredentialValidator` and `JwtPresentationValidator`
  (each with `validate` for 1.1, deprecated, and `validate_v2` for 2.0, picked by the caller
  from `typ`)
  over `JwsVerifier` + `resolver::KeyResolver` (the key the token's `KeyReference` names, under
  `assertionMethod` or `authentication`), `TimeOptions` (explicit `now`, leeway), issuer and
  holder binding to the party the `KeyReference` names, audience and nonce, accepted `typ` beyond the profile's,
  `jose::AcceptedAlgorithms` per signing party, each list governing the signature of that party
  alone: the credential's issuer (`CredentialValidationOptions`, in `sd_jwt_vc` the issuer-signed
  JWT, `SdJwtValidationOptions`), the presentation's holder (`PresentationValidationOptions`, in
  `linked_vp` `LinkedVpValidationOptions`), the holder's key binding JWT (`KeyBindingOptions`) and
  the Status Issuer's status list token (`StatusListCheck::with_accepted_algorithms`, which no
  list of the credential options reaches);
  `with_accepted_algorithms_for_presentation_and_credentials` sets one list on a presentation,
  its credentials and their key binding JWTs. A token in another algorithm is refused once its
  header is decoded: its claims are not read (for a status list token, the list is not
  decompressed), no key is resolved for it and nothing is verified. A linked presentation and
  a domain linkage credential are first checked for their DID and origin, so one of another
  party is reported as such whatever its algorithm. The list governs the `alg` of the
  JWS; the algorithms the certificates of an `x5c` chain are signed in are the `X509Resolver`'s,
  `SubjectHolderRelationship`, `FailFast`, one format-agnostic `StatusCheck` trait over
  `CredentialStatus::Vcdm` (and `CredentialStatus::StatusClaim` with `status-list`, for the
  `status` claim of SD-JWT and JWT credentials alike, Token Status List §6.1) with a `StatusPolicy`,
  `extract_issuer`/`extract_holder` (ADR 0004, ADR 0006); `ClaimPath` (SD-JWT VC §5.6.1, OID4VP §7 claims path pointer),
  re-exported from `sd_jwt_vc`.
- `sd_jwt_vc` (`sd-jwt`): RFC 9901 implemented in the crate (ADR 0005): `Disclosure`,
  `SdJwt` (parse, `process` per §7.1, `disclose`/`select` for presentation, `sign_key_binding`),
  `SdJwtBuilder` concealing claims at `ClaimPath`s (recursive disclosures, decoys, pluggable
  salts); `SdJwtJson`, the SD-JWT in the JWS JSON Serialization (RFC 9901 §8) with one or several
  issuer signatures, `disclosures` and `kb_jwt` in the first unprotected header, the key binding
  JWT's `sd_hash` over the first signature, `sign_json` on the builders (ADR 0014); `SdJwtVc` with `typ: dc+sd-jwt` (`vc+sd-jwt` accepted when the payload has `vct`),
  `SdJwtVcClaims` with the registered claims first-class and the non-disclosable ones
  enforced, `SdJwtVcBuilder`; `SdJwtCredentialV2` for a VCDM 2.0 credential secured with
  SD-JWT (VC-JOSE-COSE §3.2.1: `typ: vc+sd-jwt`, the `CredentialV2` as the payload, `cnf` and
  `status` beside it), `SdJwtCredentialV2Builder`, and `EnvelopedVc::to_sd_jwt` for the
  `application/vc+sd-jwt` envelope of a VCDM 2.0 presentation; `TypeMetadata` with claim paths, `extends` folding, claim validation and `Integrity`
  metadata; `SdJwtCredentialValidator` over `KeyResolver` + `JwsVerifier` (`validate` an SD-JWT
  VC, `validate_v2` a VCDM 2.0 credential: issuer key from the token's `KeyReference` under
  `assertionMethod`, `iss` or `issuer` bound to the party it names, time claims and validity
  period, key binding with `KeyBindingOptions` and the holder key from `cnf` (`jwk` or `kid`)
  under `authentication`, required as the `KeyBindingPolicy` decides: whenever the options are
  given (the default), or whenever the credential has `cnf` (HAIP), the `vc` `StatusCheck` with a `StatusPolicy` for `status` and
  `credentialStatus`; `validate_json` and `validate_json_v2` for an `SdJwtJson`: every signature
  in an accepted algorithm validated as that of a compact SD-JWT, the others ignored, at least
  one counting, one in each `required_algorithms`, no key twice, one issuer, a
  `SignatureResult` per signature, ADR 0014). `JwtPresentationValidator::validate_v2` unwraps `vc+sd-jwt` envelopes
  next to `vc+jwt` ones (`PresentedCredentialV2`), with key binding required per
  `PresentationValidationOptions` and its `KeyBindingPolicy`.
- `mdoc` (`mdoc`): ISO/IEC 18013-5 implemented in the crate with the CBOR and COSE it needs (ADR
  0016): `cbor::Value`; `IssuerSigned` (parse, `select` for presentation, `to_json`) with its
  `MobileSecurityObject`, `MdocBuilder` issuing one under the certificate chain of a `Signer`;
  `DeviceResponse` of `Document`s, `Document::sign` with the device key over a `SessionTranscript`,
  which the protocol defines; `MdocValidator` over `KeyResolver` + `JwsVerifier` (`validate` what
  the issuer signed: certificate chain and extended key usage, signature, document type, digests,
  validity, the `vc` `StatusCheck` for `status`; `validate_presentation` the device signature and
  key authorizations too). `deviceMac` is refused.
- `status_list` (`status-list`): the IETF Token Status List (draft 21), which the draft defines for
  any JWT (§6.1), so it serves JWT and SD-JWT credentials alike and needs no SD-JWT code:
  `Status`/`StatusListRef`/`StatusMechanism` for the `status` claim, `StatusType`, `StatusList`
  (ZLIB bit array) and `StatusListToken` (signed with any `Signer`, read with `status_of`), and,
  with `did-web` as well, `StatusListCheck`, the `vc` `StatusCheck` over an `HttpClient`:
  `Accept: application/statuslist+jwt`, and at most three redirects, each target `https` and
  fetched through the client again so that every hop passes its address checks; its
  `StatusError` tells a list that could not be fetched from one that is invalid, signed by a key
  that does not resolve, expired or too short, so that a caller can retry only the first. It
  depends on `vc` for `Jwt` and `JwtClaims`. `sd_jwt_vc` keeps deprecated aliases of its types,
  and `sd_jwt_vc::validation::StatusListCheck`, for one release.
- `domain_linkage` (`domain-linkage`): `DomainLinkageConfiguration` (JWT entries typed, Linked
  Data Proof entries carried as data), `DomainLinkageCredentialBuilder`, `DomainLinkageValidator`
  implementing the DIF Well Known DID Configuration checks (`iss == sub ==
  credentialSubject.id`, one `origin` matching the requested one after normalization, `exp`
  present, no `id`, no extra header parameters or claims, signature under `assertionMethod`);
  validation of a configuration is at-least-one, reporting the rest as errors, and validates at
  most `max_credentials` (32 by default) entries of one configuration. For the controller of
  the origin, `entries` reads each JWT entry back without verifying it (`UnverifiedLinkage`:
  DID, origin, issuer, `nbf`, `exp`), `earliest_expiry` says when to renew, and
  `remove_origin` unlinks an origin. The module re-exports `Credential` and `DecodedCredential`
  without the deprecation the `vc` paths carry, since the specification requires VCDM 1.1.
  `fetch_configuration` gets the resource over the injected `methods::web::HttpClient` (HTTPS
  only; `404`/`410` is `NotPublished`, a state rather than a failure), `service`/`services`
  build and read `LinkedDomains` entries, and `DomainLinkageClient` fetches and validates per
  origin, per DID at an origin, or for every origin of a DID document or resolved DID, fetching
  at most `max_origins` (32 by default) origins per document.
- `linked_vp` (`linked-vp`): DIF Linked Verifiable Presentation v1.0.0. `service`/`services`
  for `LinkedVerifiablePresentation` entries (a map endpoint or a non-URL is an error, never
  skipped), `LinkedPresentationV2Builder` (VCDM 2.0 `vp+jwt`, credentials enveloped) and the
  deprecated `LinkedPresentationBuilder` (VCDM 1.1 JWT, `iss == sub == holder`, optional `exp`,
  no `aud`/`nonce`), `LinkedVpValidator` over `JwtPresentationValidator` (holder and the DID of
  `kid` checked against the linking DID before any key is resolved, key under
  `authentication`, `AlwaysSubject` by default, the specification's `vp+ld+jwt`/`vc+ld+jwt`
  `typ` values accepted through `additional_typ`), `LinkedVpClient` fetching over an
  `HttpClient` (HTTPS only) with one report per URL, fetching at most `max_urls` (32 by
  default) URLs per document. JSON-LD presentations are reported as
  unsupported; hashlinks are passed through unverified.

## Conformance and CI

- DID documents: W3C DID Core JSON representation; did:key, did:jwk, did:web vectors.
- JOSE: RFC 7515/7517/7638 vectors; cross-verification against `jsonwebtoken` where it supports the
  algorithm and against `k256` for ES256K.
- Key stores: `keys::testsuite` against every backend; PKCS#11 against SoftHSM2 in CI.
- Credentials: DIF DID configuration and Linked Verifiable Presentation examples; SD-JWT VC draft examples; the `openid4vc` test suite
  once ported.
- mdoc: RFC 8949 Appendix A and F; the `DeviceResponse` of ISO/IEC 18013-5 Annex D.
- Determinism: same inputs produce byte-identical documents and configuration resources.
- Layer boundary: `cargo build --no-default-features --features did-key,software` must succeed and
  `cargo tree` in that configuration must not list `time`, `miniz_oxide` or `sd-jwt-payload`.
- `cargo hack --each-feature`, `cargo publish --dry-run`, `cargo deny`, and clippy with
  `-D warnings` on the default lint set plus the lints `[lints.clippy]` in `Cargo.toml` adds:
  `clippy::pedantic` without `must_use_candidate` and `assert_is_empty`, and `dbg_macro`, `todo`, `print_stdout`,
  `print_stderr`. A deliberate exception is an `#[expect(clippy::…, reason = "…")]` on the item,
  or on a test file for the lints its specification vectors trip, never a bare `allow`.
  `clippy.toml` lists the names `doc_markdown` takes for code but are not (`EdDSA`, `SIOPv2`, …).
- Fuzzing: `cargo-fuzz` targets in `fuzz/` over every parser (DID syntax and documents, the DID
  methods, JOSE, JWE, VC JWTs, SD-JWT and its builder, SD-JWT VC metadata, linked presentations,
  mdoc),
  seeded from the specification vectors (`fuzz/seeds/`, one named file per example; the
  generated corpus is cached in CI, not committed), asserting no panics and serialization round
  trips; a minute per target on pull requests, ten minutes nightly. `fuzz/README.md` is the
  guide.

## References

- W3C DID Core 1.0: https://www.w3.org/TR/did-core/ (DID syntax ABNF in §3.1, DID URL syntax in §3.2)
- W3C DID Resolution: https://www.w3.org/TR/did-resolution/
- W3C Controlled Identifiers (verification material types): https://www.w3.org/TR/cid-1.0/
- did:key: https://w3c-ccg.github.io/did-key-spec/
- did:jwk: https://github.com/quartzjer/did-jwk/blob/main/spec.md
- did:web: https://w3c-ccg.github.io/did-method-web/
- DIF Well Known DID Configuration: https://identity.foundation/.well-known/resources/did-configuration/
- DIF Linked Verifiable Presentation v1.0.0: https://identity.foundation/linked-vp/spec/v1.0.0/
- RFC 3986 (URI, percent-encoding), RFC 7515 (JWS), RFC 7516 (JWE), RFC 7517 (JWK), RFC 7638 (JWK thumbprint)
