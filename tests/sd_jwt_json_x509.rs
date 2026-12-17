//! `SdJwtCredentialValidator` on JWS JSON serialized SD-JWTs (RFC 9901 §8) signed with
//! certificate chains (SD-JWT VC §3.5). An SD-JWT without `iss` has the subject of a
//! certificate as its issuer, so its signatures must come with certificates of one subject.
//! The chains are built here by hand: two keys certified by one root, directly or through an
//! issuing CA, and by CAs under another root.
#![cfg(all(feature = "sd-jwt", feature = "x509"))]

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};

use identity_kit::jose::{AcceptedAlgorithms, CertifiedSigner, DefaultVerifier, Jwk, JwsAlgorithm};
use identity_kit::resolver::{
    CompositeKeyResolver, JwkResolver, KeyReference, KeyResolutionError, KeyResolver, KeyRole,
    ResolvedKey, X509Certificate, X509Resolver,
};
use identity_kit::sd_jwt_vc::validation::SdJwtValidationOptions;
use identity_kit::sd_jwt_vc::{
    SdJwtCredentialValidator, SdJwtError, SdJwtJson, SdJwtValidationError, SdJwtVcBuilder,
    SdJwtVcError, SignatureOutcome,
};
use identity_kit::vc::CredentialError;
use identity_kit::vc::validation::{TimeOptions, ValidationError};
use serde_json::{Value, json};

use common::fixtures::{issued_at, now};
use common::{Ed25519Signer, Es256Signer};

use JwsAlgorithm::{ES256, EdDSA};

const VCT: &str = "https://credentials.example.com/identity_credential";

/// DER: a tag, the length and the content.
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut der = vec![tag];
    match content.len() {
        length @ 0..0x80 => der.push(u8::try_from(length).unwrap()),
        length @ 0x80..0x100 => der.extend([0x81, u8::try_from(length).unwrap()]),
        length => {
            der.push(0x82);
            der.extend(u16::try_from(length).unwrap().to_be_bytes());
        }
    }
    der.extend_from_slice(content);
    der
}

fn sequence(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

fn bit_string(bytes: &[u8]) -> Vec<u8> {
    tlv(0x03, &[&[0][..], bytes].concat())
}

/// The name `CN=<common_name>`.
fn name(common_name: &str) -> Vec<u8> {
    let attribute = sequence(&[
        &[0x06, 0x03, 0x55, 0x04, 0x03],
        &tlv(0x0c, common_name.as_bytes()),
    ]);
    sequence(&[&tlv(0x31, &attribute)])
}

/// The empty name: a subject identified by its alternative names alone (RFC 5280 §4.1.2.6).
fn no_name() -> Vec<u8> {
    sequence(&[])
}

/// `id-Ed25519` (RFC 8410), as a signature algorithm and as the algorithm of a key.
const ED25519: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];

/// The `basicConstraints` extension of a CA, critical.
fn basic_constraints() -> Vec<u8> {
    sequence(&[
        &[0x06, 0x03, 0x55, 0x1d, 0x13],
        &[0x01, 0x01, 0xff],
        &tlv(0x04, &sequence(&[&[0x01, 0x01, 0xff]])),
    ])
}

/// The `subjectAltName` extension with `dns_names`, critical as it is for an empty subject.
fn subject_alt_name(dns_names: &[&str]) -> Vec<u8> {
    let names: Vec<Vec<u8>> = dns_names
        .iter()
        .map(|dns_name| tlv(0x82, dns_name.as_bytes()))
        .collect();
    let names: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
    sequence(&[
        &[0x06, 0x03, 0x55, 0x1d, 0x11],
        &[0x01, 0x01, 0xff],
        &tlv(0x04, &sequence(&names)),
    ])
}

fn ed25519_spki(key: &ed25519_dalek::SigningKey) -> Vec<u8> {
    sequence(&[ED25519, &bit_string(key.verifying_key().as_bytes())])
}

/// The `SubjectPublicKeyInfo` of the RFC 7515 A.3 key.
fn es256_spki() -> Vec<u8> {
    let point = Es256Signer::rfc7515_a3()
        .key
        .verifying_key()
        .to_sec1_point(false);
    sequence(&[
        // `id-ecPublicKey` with the curve `prime256v1`.
        &sequence(&[
            &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01],
            &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
        ]),
        &bit_string(point.as_bytes()),
    ])
}

/// A version 3 certificate the root issues to `subject`, a DER name, for `subject_key` (a
/// `SubjectPublicKeyInfo`) with `extensions`, valid from 2020 to 2049.
fn certificate(serial: u8, subject: &[u8], subject_key: &[u8], extensions: &[Vec<u8>]) -> Vec<u8> {
    ROOT.issue(serial, subject, subject_key, extensions)
}

/// A certification authority: the seed of its Ed25519 key and its name.
struct Ca {
    seed: u8,
    name: &'static str,
}

/// The root of [`validator`].
const ROOT: Ca = Ca {
    seed: 42,
    name: "Example Root",
};

impl Ca {
    fn key(&self) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[self.seed; 32])
    }

    /// A version 3 certificate this CA issues to `subject`, a DER name, for `subject_key` (a
    /// `SubjectPublicKeyInfo`) with `extensions`, valid from 2020 to 2049.
    fn issue(
        &self,
        serial: u8,
        subject: &[u8],
        subject_key: &[u8],
        extensions: &[Vec<u8>],
    ) -> Vec<u8> {
        use ed25519_dalek::Signer as _;
        let validity = sequence(&[&tlv(0x17, b"200101000000Z"), &tlv(0x17, b"491231235959Z")]);
        let mut parts = vec![
            // `[0] EXPLICIT INTEGER 2`: version 3.
            vec![0xa0, 0x03, 0x02, 0x01, 0x02],
            tlv(0x02, &[serial]),
            ED25519.to_vec(),
            name(self.name),
            validity,
            subject.to_vec(),
            subject_key.to_vec(),
        ];
        if !extensions.is_empty() {
            let extensions: Vec<&[u8]> = extensions.iter().map(Vec::as_slice).collect();
            parts.push(tlv(0xa3, &sequence(&extensions)));
        }
        let parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        let tbs = sequence(&parts);
        let signature = self.key().sign(&tbs).to_bytes();
        sequence(&[&tbs, ED25519, &bit_string(&signature)])
    }

    /// The certificate this CA issues to the CA `subject`.
    fn certify(&self, serial: u8, subject: &Ca) -> Vec<u8> {
        self.issue(
            serial,
            &name(subject.name),
            &ed25519_spki(&subject.key()),
            &[basic_constraints()],
        )
    }

    /// This CA's self-signed certificate, as a trust anchor.
    fn root(&self) -> Vec<u8> {
        self.certify(1, self)
    }

    /// The RFC 7515 A.3 key, which signs ES256, certified for `subject`, with `chain` after
    /// the leaf.
    fn es256_signer(
        &self,
        serial: u8,
        subject: &str,
        chain: &[Vec<u8>],
    ) -> CertifiedSigner<Es256Signer> {
        let leaf = self.issue(serial, &name(subject), &es256_spki(), &[]);
        CertifiedSigner::new(
            Es256Signer::rfc7515_a3(),
            [vec![leaf], chain.to_vec()].concat(),
        )
    }

    /// The RFC 8037 key, which signs EdDSA, certified for `subject`, with `chain` after the
    /// leaf.
    fn eddsa_signer(
        &self,
        serial: u8,
        subject: &str,
        chain: &[Vec<u8>],
    ) -> CertifiedSigner<Ed25519Signer> {
        let signer = Ed25519Signer::rfc8037();
        let leaf = self.issue(serial, &name(subject), &ed25519_spki(&signer.key), &[]);
        CertifiedSigner::new(signer, [vec![leaf], chain.to_vec()].concat())
    }
}

fn root() -> Vec<u8> {
    ROOT.root()
}

/// The RFC 7515 A.3 key, which signs ES256, certified by the root for `subject`.
fn es256_signer(serial: u8, subject: &str) -> CertifiedSigner<Es256Signer> {
    ROOT.es256_signer(serial, subject, &[])
}

/// The RFC 8037 key, which signs EdDSA, certified by the root for `subject`.
fn eddsa_signer(serial: u8, subject: &str) -> CertifiedSigner<Ed25519Signer> {
    ROOT.eddsa_signer(serial, subject, &[])
}

fn validator() -> SdJwtCredentialValidator<X509Resolver> {
    SdJwtCredentialValidator::new(X509Resolver::new([root()]).unwrap(), DefaultVerifier)
}

fn options() -> SdJwtValidationOptions {
    SdJwtValidationOptions::new().with_time(TimeOptions::at(now()))
}

fn accepting(algorithms: impl Into<AcceptedAlgorithms>) -> SdJwtValidationOptions {
    options().with_accepted_algorithms(algorithms)
}

/// An SD-JWT VC that names no issuer: its issuer is the subject of a certificate.
fn builder() -> SdJwtVcBuilder {
    SdJwtVcBuilder::new(VCT)
        .with_issued_at(issued_at())
        .with_claim("given_name", "Erika")
        .conceal(["given_name"])
}

fn verified(outcome: &SignatureOutcome) -> bool {
    matches!(
        outcome,
        SignatureOutcome::Verified(KeyReference::X509Chain(_))
    )
}

#[tokio::test]
async fn certificates_of_one_subject_sign_an_sd_jwt_that_names_no_issuer() {
    let es256 = es256_signer(2, "Example Issuer");
    let eddsa = eddsa_signer(3, "Example Issuer");

    for signers in [[&es256 as _, &eddsa as _], [&eddsa as _, &es256 as _]] {
        let sd_jwt = builder().sign_json(&signers).await.unwrap();
        assert!(sd_jwt.payload().unwrap().get("iss").is_none());
        for signature in sd_jwt.signatures() {
            assert!(signature.protected_header().contains_key("x5c"));
            assert_eq!(signature.protected_kid(), None);
        }

        for options in [
            options(),
            accepting([ES256, EdDSA]),
            options().with_required_algorithms([ES256, EdDSA]),
        ] {
            let validated = validator().validate_json(&sd_jwt, &options).await.unwrap();
            assert_eq!(validated.signatures.len(), 2);
            assert!(
                validated
                    .signatures
                    .iter()
                    .all(|result| verified(&result.outcome))
            );
            assert!(matches!(validated.issuer_key, KeyReference::X509Chain(_)));
            assert_eq!(validated.credential.claims().iss, None);
        }
    }
}

#[tokio::test]
async fn certificates_of_two_subjects_do_not_sign_one_sd_jwt_that_names_no_issuer() {
    let issuer = es256_signer(2, "Example Issuer");
    let other = eddsa_signer(3, "Another Party");

    // Each of them alone is the issuer of what it signs.
    validator()
        .validate_json(&builder().sign_json(&[&issuer]).await.unwrap(), &options())
        .await
        .unwrap();
    validator()
        .validate_json(&builder().sign_json(&[&other]).await.unwrap(), &options())
        .await
        .unwrap();

    // Together, in either order, there is no one issuer: both signatures verify, each under
    // a chain to the root, and the SD-JWT is refused.
    for signers in [[&issuer as _, &other as _], [&other as _, &issuer as _]] {
        let sd_jwt = builder().sign_json(&signers).await.unwrap();
        for options in [
            options(),
            accepting([ES256, EdDSA]),
            options().with_required_algorithms([ES256, EdDSA]),
        ] {
            let error = validator()
                .validate_json(&sd_jwt, &options)
                .await
                .unwrap_err();
            assert!(
                matches!(
                    error,
                    SdJwtValidationError::CertificateSubjectMismatch {
                        first: 0,
                        second: 1
                    }
                ),
                "{error:?}"
            );
            assert_eq!(
                error.to_string(),
                "signatures 0 and 1 are by certificates of different subjects, and the SD-JWT \
                 names no issuer"
            );
        }
        // A verifier of one algorithm has one signature and so one issuer: the other
        // signature is ignored, and its certificate with it.
        for alg in [ES256, EdDSA] {
            let validated = validator()
                .validate_json(&sd_jwt, &accepting([alg]))
                .await
                .unwrap();
            let counted: Vec<_> = validated
                .signatures
                .iter()
                .filter(|result| verified(&result.outcome))
                .collect();
            assert_eq!(counted.len(), 1);
            assert_eq!(counted[0].algorithm, alg.to_string());
        }
    }
}

/// A CA the root certifies, whose name another CA can give one of its own.
const ISSUING_CA: Ca = Ca {
    seed: 44,
    name: "Example Issuing CA",
};

/// Another root, trusted next to [`ROOT`] by [`two_anchors`].
const OTHER_ROOT: Ca = Ca {
    seed: 43,
    name: "Other Root",
};

/// A validator trusting [`ROOT`] and [`OTHER_ROOT`].
fn two_anchors() -> SdJwtCredentialValidator<X509Resolver> {
    SdJwtCredentialValidator::new(
        X509Resolver::new([root(), OTHER_ROOT.root()]).unwrap(),
        DefaultVerifier,
    )
}

fn is_mismatch(error: &SdJwtValidationError) -> bool {
    matches!(
        error,
        SdJwtValidationError::CertificateSubjectMismatch {
            first: 0,
            second: 1
        }
    )
}

/// A subject name is unique among the certificates of one CA (RFC 5280 §4.1.2.6), not across
/// CAs: the same name certified under another trust anchor is another party, and does not
/// add a signature to the issuer's credential.
#[tokio::test]
async fn a_subject_name_under_another_trust_anchor_is_another_subject() {
    let issuer = es256_signer(2, "Example Issuer");
    // A CA under the other root, named as the root of the issuer.
    let impostor_ca = Ca {
        seed: 45,
        name: ROOT.name,
    };
    let impostors = [
        OTHER_ROOT.eddsa_signer(3, "Example Issuer", &[]),
        impostor_ca.eddsa_signer(3, "Example Issuer", &[OTHER_ROOT.certify(2, &impostor_ca)]),
    ];
    for impostor in &impostors {
        // Each chain validates, and its subject alone is the issuer of what it signs.
        two_anchors()
            .validate_json(&builder().sign_json(&[impostor]).await.unwrap(), &options())
            .await
            .unwrap();
        let sd_jwt = builder().sign_json(&[&issuer, impostor]).await.unwrap();
        for options in [
            options(),
            options().with_required_algorithms([ES256, EdDSA]),
        ] {
            let error = two_anchors()
                .validate_json(&sd_jwt, &options)
                .await
                .unwrap_err();
            assert!(is_mismatch(&error), "{error:?}");
        }
    }
}

/// Under one trust anchor, the same subject name from two issuing CAs is two subjects; from
/// one CA, it is one, whatever keys that CA certified for it.
#[tokio::test]
async fn a_subject_is_named_by_the_ca_that_certifies_it() {
    let issuing = [ROOT.certify(2, &ISSUING_CA)];
    let other_ca = Ca {
        seed: 46,
        name: "Another Issuing CA",
    };
    let es256 = ISSUING_CA.es256_signer(3, "Example Issuer", &issuing);

    let one_ca = builder()
        .sign_json(&[
            &es256,
            &ISSUING_CA.eddsa_signer(4, "Example Issuer", &issuing),
        ])
        .await
        .unwrap();
    let two_cas = builder()
        .sign_json(&[
            &es256,
            &other_ca.eddsa_signer(4, "Example Issuer", &[ROOT.certify(3, &other_ca)]),
        ])
        .await
        .unwrap();
    for options in [
        options(),
        options().with_required_algorithms([ES256, EdDSA]),
    ] {
        let validated = validator().validate_json(&one_ca, &options).await.unwrap();
        assert!(
            validated
                .signatures
                .iter()
                .all(|result| verified(&result.outcome))
        );
        let error = validator()
            .validate_json(&two_cas, &options)
            .await
            .unwrap_err();
        assert!(is_mismatch(&error), "{error:?}");
    }
}

/// Two CAs of one name are two CAs when different CAs certify them: the same subject name
/// from each is two subjects, though the leaves name the same issuer under one trust anchor.
#[tokio::test]
async fn a_subject_is_named_by_every_ca_on_its_path() {
    let parents = [
        Ca {
            seed: 47,
            name: "Example Parent CA",
        },
        Ca {
            seed: 48,
            name: "Another Parent CA",
        },
    ];
    let issuing = [
        Ca {
            seed: 49,
            name: ISSUING_CA.name,
        },
        Ca {
            seed: 50,
            name: ISSUING_CA.name,
        },
    ];
    let chain = |index: usize| {
        [
            parents[index].certify(3, &issuing[index]),
            ROOT.certify(2, &parents[index]),
        ]
    };
    let sd_jwt = builder()
        .sign_json(&[
            &issuing[0].es256_signer(4, "Example Issuer", &chain(0)),
            &issuing[1].eddsa_signer(4, "Example Issuer", &chain(1)),
        ])
        .await
        .unwrap();
    for options in [
        options(),
        options().with_required_algorithms([ES256, EdDSA]),
    ] {
        let error = validator()
            .validate_json(&sd_jwt, &options)
            .await
            .unwrap_err();
        assert!(is_mismatch(&error), "{error:?}");
    }
    // Each signature alone has one subject.
    for algorithm in [ES256, EdDSA] {
        validator()
            .validate_json(&sd_jwt, &accepting([algorithm]))
            .await
            .unwrap();
    }
}

/// A CA that rolls its key over keeps its name (RFC 5280 §4.1.2.6): the same subject name
/// it certified under its old key and its new one is one subject.
#[tokio::test]
async fn a_ca_that_rolls_its_key_over_names_one_subject() {
    let rolled_over = Ca {
        seed: 51,
        name: ISSUING_CA.name,
    };
    let sd_jwt = builder()
        .sign_json(&[
            &ISSUING_CA.es256_signer(3, "Example Issuer", &[ROOT.certify(2, &ISSUING_CA)]),
            &rolled_over.eddsa_signer(4, "Example Issuer", &[ROOT.certify(5, &rolled_over)]),
        ])
        .await
        .unwrap();
    for options in [
        options(),
        options().with_required_algorithms([ES256, EdDSA]),
    ] {
        let validated = validator().validate_json(&sd_jwt, &options).await.unwrap();
        assert!(
            validated
                .signatures
                .iter()
                .all(|result| verified(&result.outcome))
        );
    }
}

/// A resolver that resolves keys with `X509Resolver` and does not forward
/// `resolve_key_and_path_at`, so its keys come without an issuer path.
struct KeysOnly(X509Resolver);

#[async_trait::async_trait]
impl KeyResolver for KeysOnly {
    async fn resolve_key(
        &self,
        key: &KeyReference,
        role: KeyRole,
    ) -> Result<Jwk, KeyResolutionError> {
        self.0.resolve_key(key, role).await
    }

    async fn resolve_key_at(
        &self,
        key: &KeyReference,
        role: KeyRole,
        now: i64,
    ) -> Result<Jwk, KeyResolutionError> {
        self.0.resolve_key_at(key, role, now).await
    }
}

/// One subject needs one issuer path, which a composite resolver names and a resolver that
/// does not forward `resolve_key_and_path_at` does not.
#[tokio::test]
async fn one_subject_needs_a_resolver_that_names_the_issuer_path() {
    let sd_jwt = builder()
        .sign_json(&[
            &es256_signer(2, "Example Issuer"),
            &eddsa_signer(3, "Example Issuer"),
        ])
        .await
        .unwrap();
    let resolver = || X509Resolver::new([root()]).unwrap();
    let composite = SdJwtCredentialValidator::new(
        CompositeKeyResolver::new()
            .with(JwkResolver)
            .with(resolver()),
        DefaultVerifier,
    );
    composite.validate_json(&sd_jwt, &options()).await.unwrap();

    let keys_only = SdJwtCredentialValidator::new(KeysOnly(resolver()), DefaultVerifier);
    let error = keys_only
        .validate_json(&sd_jwt, &options())
        .await
        .unwrap_err();
    assert!(is_mismatch(&error), "{error:?}");
    // One signature has one subject, whatever the resolver says of issuer paths.
    keys_only
        .validate_json(&sd_jwt, &accepting([ES256]))
        .await
        .unwrap();
}

/// Forwards `resolve_key_and_path_at` to `X509Resolver` and counts the calls; refuses to
/// resolve a key without its path.
struct ResolvedOnce(X509Resolver, AtomicUsize);

#[async_trait::async_trait]
impl KeyResolver for ResolvedOnce {
    async fn resolve_key(&self, key: &KeyReference, _: KeyRole) -> Result<Jwk, KeyResolutionError> {
        Err(KeyResolutionError::msg(format!(
            "{key:?} resolved without its path"
        )))
    }

    async fn resolve_key_and_path_at(
        &self,
        key: &KeyReference,
        role: KeyRole,
        now: i64,
    ) -> Result<ResolvedKey, KeyResolutionError> {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.resolve_key_and_path_at(key, role, now).await
    }
}

/// The validator compares the issuer paths the keys it verified were resolved with: one
/// resolution for each signature, and none other a resolver could answer differently.
#[tokio::test]
async fn the_issuer_path_is_that_of_the_resolution_that_gave_the_key() {
    let sd_jwt = builder()
        .sign_json(&[
            &es256_signer(2, "Example Issuer"),
            &eddsa_signer(3, "Example Issuer"),
        ])
        .await
        .unwrap();
    let validator = SdJwtCredentialValidator::new(
        ResolvedOnce(X509Resolver::new([root()]).unwrap(), AtomicUsize::new(0)),
        DefaultVerifier,
    );
    validator.validate_json(&sd_jwt, &options()).await.unwrap();
    assert_eq!(validator.resolver().1.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn one_certified_key_does_not_count_twice() {
    let issuer = es256_signer(2, "Example Issuer");
    let reissued = es256_signer(4, "Example Issuer");
    let eddsa = eddsa_signer(3, "Example Issuer");

    // The same certificate under two signatures is refused before anything is signed.
    let error = builder()
        .sign_json(&[&issuer, &es256_signer(2, "Example Issuer")])
        .await
        .unwrap_err();
    assert!(
        matches!(
            &error,
            SdJwtVcError::SdJwt(SdJwtError::Format(reason))
                if reason == "the headers of signatures 0 and 1 name the same key"
        ),
        "{error:?}"
    );

    // One key under two certificates: the headers differ, and validation finds one key.
    let sd_jwt = builder()
        .sign_json(&[&eddsa, &issuer, &reissued])
        .await
        .unwrap();
    let error = validator()
        .validate_json(&sd_jwt, &options())
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            SdJwtValidationError::RepeatedKey {
                first: 1,
                second: 2
            }
        ),
        "{error:?}"
    );
    validator()
        .validate_json(&sd_jwt, &accepting([EdDSA]))
        .await
        .unwrap();

    // An entry copied.
    let sd_jwt = builder().sign_json(&[&eddsa, &issuer]).await.unwrap();
    let mut value = serde_json::to_value(&sd_jwt).unwrap();
    let copy = value["signatures"][1].clone();
    value["signatures"].as_array_mut().unwrap().push(copy);
    let copied = SdJwtJson::parse(&value.to_string()).unwrap();
    let error = validator()
        .validate_json(&copied, &options())
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            SdJwtValidationError::RepeatedKey {
                first: 1,
                second: 2
            }
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn without_an_issuer_every_counting_signature_needs_a_certificate_chain() {
    let issuer = es256_signer(2, "Example Issuer");
    let named = Ed25519Signer::rfc8037().with_kid("did:web:issuer.example#key");
    let sd_jwt = builder().sign_json(&[&issuer, &named]).await.unwrap();

    let error = validator()
        .validate_json(&sd_jwt, &options())
        .await
        .unwrap_err();
    let SdJwtValidationError::Signatures { results, .. } = &error else {
        panic!("{error:?}")
    };
    assert!(matches!(results[0].outcome, SignatureOutcome::NotExamined));
    assert!(matches!(
        &results[1].outcome,
        SignatureOutcome::Failed(error) if matches!(
            **error,
            SdJwtValidationError::Validation(ValidationError::Credential(
                CredentialError::MissingClaim("iss")
            ))
        )
    ));
    validator()
        .validate_json(&sd_jwt, &accepting([ES256]))
        .await
        .unwrap();

    // An `x5c` that is no chain makes no reference, and the `kid` beside it identifies no
    // issuer: the signature fails before any key is looked up.
    let mut json: Value = serde_json::from_str(&sd_jwt.to_string()).unwrap();
    let protected: Value = serde_json::from_slice(&common::decode(
        json["signatures"][1]["protected"].as_str().unwrap(),
    ))
    .unwrap();
    let mut header = protected.clone();
    header["x5c"] = json!([]);
    json["signatures"][1]["protected"] =
        json!(common::encode(&serde_json::to_vec(&header).unwrap()));
    let sd_jwt = SdJwtJson::parse(&json.to_string()).unwrap();
    let counting = SdJwtCredentialValidator::new(
        ResolvedOnce(X509Resolver::new([root()]).unwrap(), AtomicUsize::new(0)),
        DefaultVerifier,
    );
    let error = counting
        .validate_json(&sd_jwt, &options())
        .await
        .unwrap_err();
    let SdJwtValidationError::Signatures { results, .. } = &error else {
        panic!("{error:?}")
    };
    assert_eq!(protected["kid"], "did:web:issuer.example#key");
    assert!(matches!(results[0].outcome, SignatureOutcome::NotExamined));
    assert!(matches!(
        &results[1].outcome,
        SignatureOutcome::Failed(error) if matches!(
            **error,
            SdJwtValidationError::Validation(ValidationError::Credential(
                CredentialError::MissingClaim("iss")
            ))
        )
    ));
    assert_eq!(counting.resolver().1.load(Ordering::SeqCst), 0);
}

#[test]
fn certificates_have_one_subject_by_their_name_or_else_by_their_alternative_names() {
    let key = es256_spki();
    let parse = |der: Vec<u8>| X509Certificate::from_der(&der).unwrap();
    let named = |serial: u8, subject: &str| parse(certificate(serial, &name(subject), &key, &[]));
    let unnamed = |serial: u8, dns_names: &[&str]| {
        let extensions = if dns_names.is_empty() {
            vec![]
        } else {
            vec![subject_alt_name(dns_names)]
        };
        parse(certificate(serial, &no_name(), &key, &extensions))
    };

    // The distinguished name, byte for byte; neither the serial number nor the key matters.
    let issuer = named(2, "Example Issuer");
    assert_eq!(issuer.subject(), "CN=Example Issuer");
    assert!(issuer.same_subject(&issuer));
    assert!(issuer.same_subject(&named(3, "Example Issuer")));
    let other_key = parse(certificate(
        4,
        &name("Example Issuer"),
        &ed25519_spki(&ROOT.key()),
        &[],
    ));
    assert!(issuer.same_subject(&other_key));
    for different in ["Example issuer", "Example Issuer ", "Another Party"] {
        assert!(!issuer.same_subject(&named(5, different)), "{different}");
        assert!(!named(5, different).same_subject(&issuer), "{different}");
    }
    // A name with alternative names next to it is still compared by the name.
    let with_names = parse(certificate(
        6,
        &name("Example Issuer"),
        &key,
        &[subject_alt_name(&["issuer.example"])],
    ));
    assert!(issuer.same_subject(&with_names));

    // Without a name: the same set of alternative names, in whatever order, and at least
    // one.
    let a = unnamed(7, &["issuer.example", "www.issuer.example"]);
    assert_eq!(a.subject(), "");
    assert!(a.same_subject(&unnamed(8, &["issuer.example", "www.issuer.example"])));
    assert!(a.same_subject(&unnamed(8, &["www.issuer.example", "issuer.example"])));
    assert!(!a.same_subject(&unnamed(8, &["issuer.example"])));
    assert!(!unnamed(8, &["issuer.example"]).same_subject(&a));
    assert!(!a.same_subject(&unnamed(8, &["issuer.example", "other.example"])));
    assert!(!unnamed(9, &[]).same_subject(&unnamed(10, &[])));
    assert!(!a.same_subject(&with_names));
    assert!(!with_names.same_subject(&a));

    // A name is unique among the certificates of one CA (RFC 5280 §4.1.2.6): the same name,
    // or the same alternative names, from another CA is another subject.
    let elsewhere = |subject: &[u8], extensions: &[Vec<u8>]| {
        parse(OTHER_ROOT.issue(11, subject, &key, extensions))
    };
    let other_issuer = elsewhere(&name("Example Issuer"), &[]);
    assert_eq!(other_issuer.subject(), issuer.subject());
    assert!(!issuer.same_subject(&other_issuer));
    assert!(!other_issuer.same_subject(&issuer));
    let other_unnamed = elsewhere(
        &no_name(),
        &[subject_alt_name(&["issuer.example", "www.issuer.example"])],
    );
    assert!(!a.same_subject(&other_unnamed));
    assert!(!other_unnamed.same_subject(&a));
}
