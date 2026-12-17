# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.7.2](https://github.com/impierce/identity-kit/compare/v0.7.1...v0.7.2) - 2026-12-17

### Added

- *(resolver)* accept pinned end-entity certificates in `x5c` chains ([#221](https://github.com/impierce/identity-kit/pull/221))
- *(resolver)* add key resolution policy per issuer ([#189](https://github.com/impierce/identity-kit/pull/189))

### Documentation

- *(sd-jwt)* document single unnamed signer and key binding claims ([#220](https://github.com/impierce/identity-kit/pull/220))

### Fixed

- *(resolver)* accept `x5c` leaves named like their CA ([#219](https://github.com/impierce/identity-kit/pull/219))

## [0.7.1](https://github.com/impierce/identity-kit/compare/v0.7.0...v0.7.1) - 2026-12-17

### Added

- *(sd-jwt)* add JSON serialization with multiple signatures ([#213](https://github.com/impierce/identity-kit/pull/213))
- *(resolver)* validate ML-DSA certificates in `X509Resolver` ([#209](https://github.com/impierce/identity-kit/pull/209))
- *(vc)* add accepted algorithms to validators ([#211](https://github.com/impierce/identity-kit/pull/211))

### Dependencies

- *(deps)* bump the cargo group across 1 directory with 4 updates ([#217](https://github.com/impierce/identity-kit/pull/217))

## [0.7.0](https://github.com/impierce/identity-kit/compare/v0.6.0...v0.7.0) - 2026-12-04

### Added

- *(jose)* add ML-DSA-44/65/87 and `AKP` keys (RFC 9964) ([#200](https://github.com/impierce/identity-kit/pull/200))
- *(vc)* [**breaking**] move timestamps from `chrono` to `time` ([#190](https://github.com/impierce/identity-kit/pull/190))

### Dependencies

- *(deps)* bump `curve25519-dalek` to 5.1.0 ([#205](https://github.com/impierce/identity-kit/pull/205))
- *(deps)* [**breaking**] bump `jsonwebtoken` to 12, `rsa` to 0.10 ([#204](https://github.com/impierce/identity-kit/pull/204))
- *(deps)* bump the cargo group across 1 directory with 4 updates ([#202](https://github.com/impierce/identity-kit/pull/202))

### Documentation

- add OpenSSF Best Practices badge ([#159](https://github.com/impierce/identity-kit/pull/159))

## [0.6.0](https://github.com/impierce/identity-kit/compare/v0.5.1...v0.6.0) - 2026-11-19

### Added

- *(resolver)* match `x5c` chain against Authority Key Identifiers ([#187](https://github.com/impierce/identity-kit/pull/187))
- *(jose)* encrypt and decrypt JWE with ECDH-ES and AES-GCM ([#178](https://github.com/impierce/identity-kit/pull/178))
- *(vc)* deprecate VCDM 1.1, except for domain linkage ([#171](https://github.com/impierce/identity-kit/pull/171))
- *(sd_jwt_vc)* add `KeyBindingPolicy` to require key binding with `cnf` ([#185](https://github.com/impierce/identity-kit/pull/185))

### Dependencies

- *(deps)* bump the cargo group with 2 updates ([#192](https://github.com/impierce/identity-kit/pull/192))

### Fixed

- *(methods)* refuse IPv6 benchmarking and documentation ranges ([#191](https://github.com/impierce/identity-kit/pull/191))
- *(identity)* [**breaking**] keep store key id out of `did:jwk` ([#188](https://github.com/impierce/identity-kit/pull/188))

## [0.5.1](https://github.com/impierce/identity-kit/compare/v0.5.0...v0.5.1) - 2026-11-17

### Added

- *(resolver)* validate `x5c` certificate chains ([#172](https://github.com/impierce/identity-kit/pull/172))

## [0.5.0](https://github.com/impierce/identity-kit/compare/v0.4.1...v0.5.0) - 2026-11-11

### Added

- *(linked_vp)* [**breaking**] add VCDM 2.0 linked presentations ([#169](https://github.com/impierce/identity-kit/pull/169))

## [0.4.1](https://github.com/impierce/identity-kit/compare/v0.4.0...v0.4.1) - 2026-11-03

### Added

- *(methods)* allow plain HTTP for local development and tests ([#163](https://github.com/impierce/identity-kit/pull/163))

## [0.4.0](https://github.com/impierce/identity-kit/compare/v0.3.0...v0.4.0) - 2026-11-02

### Added

- *(utoipa)* add OpenAPI schemas for `Jwt` and `SdJwt` ([#161](https://github.com/impierce/identity-kit/pull/161))
- *(resolver)* add `DocumentKeyResolver` over DID documents supplied by the caller ([#148](https://github.com/impierce/identity-kit/pull/148))

### Fixed

- *(status-list)* [**breaking**] reject status list tokens issued in the future ([#158](https://github.com/impierce/identity-kit/pull/158))
- *(keys)* keep SoftHSM2 key generation apart from token searches ([#156](https://github.com/impierce/identity-kit/pull/156))
- *(linked-vp)* [**breaking**] fail malformed endpoint URLs and credential entries alone ([#147](https://github.com/impierce/identity-kit/pull/147))
- *(domain-linkage)* reject configuration without entries ([#146](https://github.com/impierce/identity-kit/pull/146))

## [0.3.0](https://github.com/impierce/identity-kit/compare/v0.2.2...v0.3.0) - 2026-10-27

### Added

- [**breaking**] keep error causes in `domain_linkage`, `linked_vp`, `methods` and `keys` ([#128](https://github.com/impierce/identity-kit/pull/128))
- *(domain-linkage)* read and edit configuration entries unverified ([#127](https://github.com/impierce/identity-kit/pull/127))
- add OpenAPI schemas for credentials, presentations and `JwsAlgorithm` ([#126](https://github.com/impierce/identity-kit/pull/126))
- [**breaking**] move Token Status List out of `sd_jwt_vc` ([#133](https://github.com/impierce/identity-kit/pull/133))
- validate plain JWTs with `JwtValidator` ([#125](https://github.com/impierce/identity-kit/pull/125))
- [**breaking**] keep error causes as `source()` ([#118](https://github.com/impierce/identity-kit/pull/118))
- *(sd-jwt)* negotiate content and follow redirects in `StatusListCheck` ([#104](https://github.com/impierce/identity-kit/pull/104))

### Documentation

- *(status-list)* pin Token Status List to draft 21 ([#135](https://github.com/impierce/identity-kit/pull/135))

### Fixed

- *(vc)* make validation futures `Send` ([#130](https://github.com/impierce/identity-kit/pull/130))
- *(sd-jwt)* return error when OS RNG fails instead of panicking ([#119](https://github.com/impierce/identity-kit/pull/119))

### Other

- adopt `clippy::pedantic` as lint baseline ([#120](https://github.com/impierce/identity-kit/pull/120))

## [0.2.2](https://github.com/impierce/identity-kit/compare/v0.2.1...v0.2.2) - 2026-10-25

### Added

- *(sd-jwt)* serialize `StatusType` ([#103](https://github.com/impierce/identity-kit/pull/103))

## [0.2.1](https://github.com/impierce/identity-kit/compare/v0.2.0...v0.2.1) - 2026-10-24

### Added

- *(vc)* check `status` claim of JWT credentials ([#94](https://github.com/impierce/identity-kit/pull/94))

### Documentation

- state vulnerability response time, test policy and bug reporting ([#91](https://github.com/impierce/identity-kit/pull/91))

## [0.2.0](https://github.com/impierce/identity-kit/compare/v0.1.0...v0.2.0) - 2026-10-23

### Added

- *(resolver)* [**breaking**] add `KeyReference`, `KeyRole` and generic `KeyResolver` ([#74](https://github.com/impierce/identity-kit/pull/74))
- *(vc)* [**breaking**] replace `SdJwtStatusCheck` with one `StatusCheck` over `CredentialStatus` ([#73](https://github.com/impierce/identity-kit/pull/73))
- *(identity)* add `Identity` trait, `IdentityKind`, `Identifier` and `KeyStoreIdentity` ([#71](https://github.com/impierce/identity-kit/pull/71))
- *(jose)* add `ecdsa_signature_from_der` and `normalize_ecdsa_signature` ([#64](https://github.com/impierce/identity-kit/pull/64))
- *(jose)* add `Jwk::from_pkcs1_der` and `to_pkcs1_der` ([#70](https://github.com/impierce/identity-kit/pull/70))
- *(keys)* [**breaking**] make `KeySigner` generic over store handle, add `from_public_jwk` ([#63](https://github.com/impierce/identity-kit/pull/63))
- *(vc)* move `ClaimPath` out of `sd-jwt` feature, add `utoipa` schema ([#66](https://github.com/impierce/identity-kit/pull/66))
- *(jose)* move `JwtClaims` and `OneOrMany` to `jose`, add `CompactJws::claims` ([#65](https://github.com/impierce/identity-kit/pull/65))
- *(keys)* add `Pkcs11KeyStore` over `cryptoki`, tested against SoftHSM2 ([#48](https://github.com/impierce/identity-kit/pull/48))
- *(did)* add `DidMethod` (method name with optional namespace) ([#59](https://github.com/impierce/identity-kit/pull/59))
- *(methods)* add `local-network` opt-in for `ReqwestClient` ([#47](https://github.com/impierce/identity-kit/pull/47))
- *(sd-jwt)* [**breaking**] add VCDM 2.0 credentials secured with SD-JWT (`vc+sd-jwt`) ([#58](https://github.com/impierce/identity-kit/pull/58))
- *(linked-vp, domain-linkage)* cap URLs fetched and credentials validated per document ([#46](https://github.com/impierce/identity-kit/pull/46))
- *(domain-linkage)* fetch DID configurations through `HttpClient` ([#44](https://github.com/impierce/identity-kit/pull/44))
- *(vc)* validate VCDM 2.0 presentations (`vp+jwt`) ([#43](https://github.com/impierce/identity-kit/pull/43))
- *(linked-vp)* add DIF Linked Verifiable Presentation ([#42](https://github.com/impierce/identity-kit/pull/42))
- *(methods)* [**breaking**] create `did:jwk` in JCS canonical form (RFC 8785) ([#40](https://github.com/impierce/identity-kit/pull/40))
- *(did)* [**breaking**] include cause of failed resolution in `ResolutionError` ([#39](https://github.com/impierce/identity-kit/pull/39))

### Dependencies

- *(deps)* [**breaking**] bump jsonwebtoken to 11, bump base64 to 0.23 ([#33](https://github.com/impierce/identity-kit/pull/33))

### Documentation

- *(jose)* ES256 verification accepts high-S signatures ([#87](https://github.com/impierce/identity-kit/pull/87))

### Fixed

- *(vc)* refuse SD-JWT payloads in JWT validators ([#85](https://github.com/impierce/identity-kit/pull/85))
- *(methods)* `ReqwestClient::new` uses no proxy ([#84](https://github.com/impierce/identity-kit/pull/84))
- *(jose)* reject RSA keys shorter than 2048 bits ([#83](https://github.com/impierce/identity-kit/pull/83))
- *(sd-jwt)* limit nesting depth in `SdJwt::process` ([#82](https://github.com/impierce/identity-kit/pull/82))
- *(keys)* destroy both PKCS#11 objects when `delete` fails on one ([#60](https://github.com/impierce/identity-kit/pull/60))

## [0.1.0](https://github.com/impierce/identity-kit/compare/v0.0.2...v0.1.0) - 2026-10-18

### Added

- add OpenAPI schemas, preludes and test vectors ([#29](https://github.com/impierce/identity-kit/pull/29))
- *(sd-jwt)* add `sd_jwt_vc` and `domain_linkage` modules ([#26](https://github.com/impierce/identity-kit/pull/26))
- *(vc)* add VCDM 1.1 JWT profile, VCDM 2.0 envelopes and validators ([#25](https://github.com/impierce/identity-kit/pull/25))
- *(methods)* add `did:key`, `did:jwk` and `did:web` methods ([#24](https://github.com/impierce/identity-kit/pull/24))
- *(keys)* add `KeyStore` trait, `KeySigner`, in-memory and software backends ([#21](https://github.com/impierce/identity-kit/pull/21))
- *(resolver)* add `DidResolver`, `DidProducer`, `Resolver` registry, cache and dereferencing ([#22](https://github.com/impierce/identity-kit/pull/22))
- *(did)* add `DidDocument`, `VerificationMethod`, `Service` and resolution types ([#20](https://github.com/impierce/identity-kit/pull/20))
- *(jose)* add `Jwk`, `JwsAlgorithm`, `JwsVerifier` and compact JWS ([#19](https://github.com/impierce/identity-kit/pull/19))
- *(did)* add `Did` and `DidUrl` types ([#4](https://github.com/impierce/identity-kit/pull/4))

### Documentation

- add feature checklist and move release process to `docs/RELEASE.md` ([#18](https://github.com/impierce/identity-kit/pull/18))

### Fixed

- [**breaking**] add cargo-fuzz targets and fix detected flaws ([#27](https://github.com/impierce/identity-kit/pull/27))
- *(jose)* reject RSA signatures that are not modulus-sized ([#23](https://github.com/impierce/identity-kit/pull/23))

### Other

- [**breaking**] raise MSRV to 1.95 under a six-month policy ([#31](https://github.com/impierce/identity-kit/pull/31))

## [0.0.2](https://github.com/impierce/identity-kit/compare/v0.0.1...v0.0.2) - 2026-10-17

### Changed

- `identity-kit` is now a library crate; 0.0.1 was a placeholder binary

### Documentation

- describe release process in README ([#3](https://github.com/impierce/identity-kit/pull/3))
- add security policy, contributing guide and code owners
