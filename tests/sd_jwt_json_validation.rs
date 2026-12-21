//! `SdJwtCredentialValidator` on SD-JWTs in the JWS JSON Serialization (RFC 9901 §8): an
//! issuer with an ES256 and an ML-DSA-65 key (RFC 9964) in one DID document signs one
//! credential with both, and a verifier validates the signatures in the algorithms it accepts.
//! Each signature that counts is held to what the signature of a compact SD-JWT is held to;
//! one that does not is ignored, its key never looked for (a resolver counts the lookups).
#![cfg(all(
    feature = "sd-jwt",
    feature = "in-memory",
    feature = "ml-dsa",
    feature = "did-jwk",
    feature = "status-list"
))]
#![expect(
    clippy::too_many_lines,
    reason = "a test walks one credential through every list of accepted algorithms"
)]

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use identity_kit::claim_path;
use identity_kit::did::{Did, DidDocument};
use identity_kit::jose::{
    AcceptedAlgorithms, DefaultVerifier, JsonJws, JwsAlgorithm, JwsError, JwsHeader, KeyType,
    SignError, Signer, VerificationError,
};
use identity_kit::keys::{InMemoryKeyStore, KeySigner, KeySpec, KeyStore};
use identity_kit::resolver::{DocumentKeyResolver, KeyReference};
use identity_kit::sd_jwt_vc::validation::{
    KeyBindingOptions, KeyBindingPolicy, SdJwtValidationOptions,
};
use identity_kit::sd_jwt_vc::{
    HashAlgorithm, KeyBinding, LEGACY_TYP, SdJwtBuilder, SdJwtCredentialV2,
    SdJwtCredentialV2Builder, SdJwtCredentialV2Error, SdJwtCredentialValidator, SdJwtError,
    SdJwtJson, SdJwtValidationError, SdJwtVc, SdJwtVcBuilder, SdJwtVcError, SignatureOutcome,
    SignatureResult, TYP,
};
use identity_kit::status_list::{Status, StatusListRef};
use identity_kit::vc::validation::{
    CredentialStatus, StatusCheck, StatusError, StatusPolicy, TimeOptions, ValidationError,
};
use identity_kit::vc::{CredentialError, CredentialV2, Jwt, JwtClaims, Subject, Timestamp};
use serde_json::{Value, json};

use common::fixtures::{
    AUDIENCE, AskedRoles, NONCE, RecordingRoles, expires_at, holder, issued_at, now,
};
use common::{decode, encode};

use JwsAlgorithm::{ES256, EdDSA, MlDsa65};

const VCT: &str = "https://credentials.example.com/identity_credential";
const ISSUER: &str = "did:web:issuer.example";
const OTHER_ISSUER: &str = "did:web:other.example";

type StoreSigner = KeySigner<Arc<InMemoryKeyStore>>;

/// The issuer's keys: an ES256 and an ML-DSA-65 key, and a second ES256 key, each named by
/// its verification method. `stranger` is the ML-DSA-65 key of another issuer.
struct Keys {
    es256: StoreSigner,
    ml_dsa: StoreSigner,
    second_es256: StoreSigner,
    stranger: StoreSigner,
}

async fn signer(
    store: &Arc<InMemoryKeyStore>,
    key_type: KeyType,
    alg: JwsAlgorithm,
    kid: &str,
) -> StoreSigner {
    let key = store.generate(KeySpec::new(key_type, alg)).await.unwrap();
    KeySigner::new(Arc::clone(store), key, alg)
        .await
        .unwrap()
        .with_kid(kid)
}

async fn keys() -> Keys {
    let store = Arc::new(InMemoryKeyStore::with_seed([7; 32]));
    Keys {
        es256: signer(&store, KeyType::P256, ES256, &format!("{ISSUER}#es256")).await,
        ml_dsa: signer(
            &store,
            KeyType::Akp,
            MlDsa65,
            &format!("{ISSUER}#ml-dsa-65"),
        )
        .await,
        second_es256: signer(&store, KeyType::P256, ES256, &format!("{ISSUER}#es256-2")).await,
        stranger: signer(
            &store,
            KeyType::Akp,
            MlDsa65,
            &format!("{OTHER_ISSUER}#ml-dsa-65"),
        )
        .await,
    }
}

/// A `did:web` document of `did` with `methods` under `assertionMethod`.
fn document(did: &str, methods: &[&StoreSigner]) -> DidDocument {
    let methods: Vec<Value> = methods
        .iter()
        .map(|signer| {
            json!({
                "id": signer.kid().unwrap(),
                "type": "JsonWebKey",
                "controller": did,
                "publicKeyJwk": signer.public_jwk()
            })
        })
        .collect();
    let ids: Vec<&Value> = methods.iter().map(|method| &method["id"]).collect();
    serde_json::from_value(json!({
        "id": did,
        "verificationMethod": methods,
        "assertionMethod": ids
    }))
    .unwrap()
}

type Validator = SdJwtCredentialValidator<RecordingRoles<DocumentKeyResolver>>;

/// A validator that resolves the keys of both issuers, and the count of its key lookups.
fn validator(keys: &Keys) -> (Validator, AskedRoles) {
    let resolver = DocumentKeyResolver::new(document(
        ISSUER,
        &[&keys.es256, &keys.ml_dsa, &keys.second_es256],
    ))
    .with(document(OTHER_ISSUER, &[&keys.stranger]));
    let (resolver, asked) = RecordingRoles::new(resolver);
    (
        SdJwtCredentialValidator::new(resolver, DefaultVerifier),
        asked,
    )
}

fn options() -> SdJwtValidationOptions {
    SdJwtValidationOptions::new().with_time(TimeOptions::at(now()))
}

fn accepting(algorithms: impl Into<AcceptedAlgorithms>) -> SdJwtValidationOptions {
    options().with_accepted_algorithms(algorithms)
}

fn with_key_binding(options: SdJwtValidationOptions) -> SdJwtValidationOptions {
    options
        .with_key_binding(KeyBindingOptions::new(AUDIENCE, NONCE).with_time(TimeOptions::at(now())))
}

/// An SD-JWT VC of the issuer, bound to the holder's key, with two concealed claims.
fn builder() -> SdJwtVcBuilder {
    SdJwtVcBuilder::new(VCT)
        .with_issuer(ISSUER)
        .with_issued_at(issued_at())
        .with_expires_at(expires_at())
        .with_holder_key(&holder().signer.public_jwk())
        .with_claim("given_name", "John")
        .with_claim("family_name", "Doe")
        .conceal(["given_name"])
        .conceal(["family_name"])
}

/// The credential signed with the issuer's ES256 key and its ML-DSA-65 key, in this order.
async fn issue(keys: &Keys) -> SdJwtJson {
    builder()
        .sign_json(&[&keys.es256, &keys.ml_dsa])
        .await
        .unwrap()
}

/// The holder presents `given_name` with key binding.
async fn present(sd_jwt: &SdJwtJson) -> SdJwtJson {
    sd_jwt
        .disclose(&[claim_path!["given_name"]])
        .unwrap()
        .sign_key_binding(&KeyBinding::new(AUDIENCE, NONCE, now()), &holder().signer)
        .await
        .unwrap()
}

/// `sd_jwt` with the JSON at `pointer` changed by `change`.
fn changed(sd_jwt: &SdJwtJson, pointer: &str, change: impl FnOnce(&mut Value)) -> SdJwtJson {
    let mut value = serde_json::to_value(sd_jwt).unwrap();
    change(value.pointer_mut(pointer).unwrap());
    SdJwtJson::parse(&value.to_string()).unwrap()
}

/// `sd_jwt` with one more signature, by `signer` under the protected header `header`: what an
/// issuer that signs each header on its own writes. `sign_json` holds the headers to what a
/// validator accepts, so what a validator makes of other ones is tested on these.
async fn cosigned(sd_jwt: &SdJwtJson, header: &Value, signer: &dyn Signer) -> SdJwtJson {
    let protected = encode(header.to_string().as_bytes());
    let payload = encode(sd_jwt.jws().payload());
    let signature = signer
        .sign(format!("{protected}.{payload}").as_bytes())
        .await
        .unwrap();
    changed(sd_jwt, "/signatures", |signatures| {
        signatures
            .as_array_mut()
            .unwrap()
            .push(json!({"protected": protected, "signature": encode(&signature)}));
    })
}

/// `sd_jwt` with one bit of the signature at `index` flipped.
fn tampered(sd_jwt: &SdJwtJson, index: usize) -> SdJwtJson {
    changed(
        sd_jwt,
        &format!("/signatures/{index}/signature"),
        |signature| {
            let mut bytes = decode(signature.as_str().unwrap());
            bytes[10] ^= 1;
            *signature = json!(encode(&bytes));
        },
    )
}

/// `sd_jwt` with its two signatures in the other order: `disclosures` and `kb_jwt` stay in the
/// first unprotected header, where RFC 9901 §8.3 has them.
fn swapped(sd_jwt: &SdJwtJson) -> SdJwtJson {
    changed(sd_jwt, "/signatures", |signatures| {
        let header = signatures[0].as_object_mut().unwrap().remove("header");
        signatures.as_array_mut().unwrap().swap(0, 1);
        if let Some(header) = header {
            signatures[0]["header"] = header;
        }
    })
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Fared {
    Verified,
    Ignored,
    Failed,
    NotExamined,
}

/// What became of each signature, by algorithm.
fn fared(results: &[SignatureResult]) -> Vec<(&str, Fared)> {
    results
        .iter()
        .enumerate()
        .map(|(index, result)| {
            assert_eq!(result.index, index);
            let fared = match &result.outcome {
                SignatureOutcome::Verified(_) => Fared::Verified,
                SignatureOutcome::Ignored => Fared::Ignored,
                SignatureOutcome::Failed(_) => Fared::Failed,
                SignatureOutcome::NotExamined => Fared::NotExamined,
                other => panic!("unexpected outcome {other:?}"),
            };
            (result.algorithm.as_str(), fared)
        })
        .collect()
}

/// The results an [`SdJwtValidationError::Signatures`] holds. Its source is the first failure
/// among them, when there is one.
fn signatures(error: SdJwtValidationError) -> Vec<SignatureResult> {
    let source = std::error::Error::source(&error).map(ToString::to_string);
    match error {
        SdJwtValidationError::Signatures { results, .. } => {
            let first = results.iter().find_map(|result| match &result.outcome {
                SignatureOutcome::Failed(error) => Some(error.to_string()),
                _ => None,
            });
            assert_eq!(source, first);
            results
        }
        other => panic!("expected the results of the signatures, got {other:?}"),
    }
}

/// Why the signature at `index` failed.
fn failure(results: &[SignatureResult], index: usize) -> &SdJwtValidationError {
    match &results[index].outcome {
        SignatureOutcome::Failed(error) => error,
        other => panic!("signature {index} did not fail: {other:?}"),
    }
}

fn is_invalid_signature(error: &SdJwtValidationError) -> bool {
    matches!(
        error,
        SdJwtValidationError::Validation(ValidationError::Signature(
            VerificationError::InvalidSignature
        ))
    )
}

fn did_url(kid: &str) -> KeyReference {
    KeyReference::DidUrl(kid.parse().unwrap())
}

use Fared::{Failed, Ignored, NotExamined, Verified};

// ---------------------------------------------------------------------------------------------
// One credential, two algorithms
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_credential_signed_in_two_algorithms_validates_by_what_the_verifier_accepts() {
    let keys = keys().await;
    let (validator, asked) = validator(&keys);
    let sd_jwt = issue(&keys).await;
    let [es256, ml_dsa] = sd_jwt.signatures() else {
        panic!("two signatures")
    };
    assert_eq!((es256.alg(), ml_dsa.alg()), (Some(ES256), Some(MlDsa65)));
    assert_eq!(es256.protected_kid(), keys.es256.kid());
    assert_eq!(ml_dsa.protected_kid(), keys.ml_dsa.kid());
    assert_eq!(
        (es256.unprotected_kid(), ml_dsa.unprotected_kid()),
        (None, None)
    );
    assert_eq!(es256.protected_header()["typ"], TYP);
    assert_eq!(ml_dsa.protected_header()["typ"], TYP);
    // ML-DSA-65 signatures are 3309 bytes (FIPS 204, Table 2).
    assert_eq!(
        (es256.signature().len(), ml_dsa.signature().len()),
        (64, 3309)
    );

    // No list, and a list with both: each signature counts and verifies under its own key.
    for options in [
        options(),
        accepting([ES256, MlDsa65]),
        accepting([MlDsa65, EdDSA, ES256]),
    ] {
        let validated = validator.validate_json(&sd_jwt, &options).await.unwrap();

        assert_eq!(
            fared(&validated.signatures),
            [("ES256", Verified), ("ML-DSA-65", Verified)]
        );
        assert_eq!(asked.take().len(), 2);
        let [first, second] = validated.signatures.as_slice() else {
            panic!("two results")
        };
        assert_eq!(first.kid.as_deref(), keys.es256.kid());
        assert_eq!(second.kid.as_deref(), keys.ml_dsa.kid());
        assert!(matches!(
            (&first.outcome, &second.outcome),
            (SignatureOutcome::Verified(a), SignatureOutcome::Verified(b))
                if *a == did_url(keys.es256.kid().unwrap()) && *b == did_url(keys.ml_dsa.kid().unwrap())
        ));
        // The credential and its key are those of the first signature that verified.
        assert_eq!(validated.issuer_key, did_url(keys.es256.kid().unwrap()));
        assert_eq!(validated.credential.header().alg, ES256);
        assert_eq!(validated.credential.claims().iss.as_deref(), Some(ISSUER));
        assert_eq!(validated.credential.payload()["family_name"], "Doe");
        assert_eq!(
            validated.credential.sd_jwt().jwt().as_str(),
            sd_jwt.signatures()[0].decode().unwrap().as_str()
        );
        assert!(validated.key_binding.is_none() && validated.holder_key.is_none());
    }

    // ES256 alone: the ML-DSA signature is ignored, and its key not looked for.
    let validated = validator
        .validate_json(&sd_jwt, &accepting([ES256]))
        .await
        .unwrap();
    assert_eq!(
        fared(&validated.signatures),
        [("ES256", Verified), ("ML-DSA-65", Ignored)]
    );
    assert_eq!(asked.take().len(), 1);
    assert_eq!(validated.issuer_key, did_url(keys.es256.kid().unwrap()));
    assert_eq!(validated.signatures[1].kid.as_deref(), keys.ml_dsa.kid());

    // ML-DSA-65 alone: the credential is the one the ML-DSA signature secures.
    let validated = validator
        .validate_json(&sd_jwt, &accepting([MlDsa65]))
        .await
        .unwrap();
    assert_eq!(
        fared(&validated.signatures),
        [("ES256", Ignored), ("ML-DSA-65", Verified)]
    );
    assert_eq!(asked.take().len(), 1);
    assert_eq!(validated.issuer_key, did_url(keys.ml_dsa.kid().unwrap()));
    assert_eq!(validated.credential.header().alg, MlDsa65);
    assert_eq!(validated.credential.payload()["given_name"], "John");
    assert_eq!(
        validated.credential.sd_jwt().jwt().as_str(),
        sd_jwt.signatures()[1].decode().unwrap().as_str()
    );

    // Neither: at least one signature must count. No key is looked for.
    for options in [accepting([EdDSA]), accepting([])] {
        let error = validator
            .validate_json(&sd_jwt, &options)
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "none of the 2 signatures is in an accepted algorithm"
        );
        assert_eq!(
            fared(&signatures(error)),
            [("ES256", Ignored), ("ML-DSA-65", Ignored)]
        );
        assert_eq!(asked.take().len(), 0);
    }
}

#[tokio::test]
async fn every_signature_in_an_accepted_algorithm_must_verify() {
    let keys = keys().await;
    let (validator, asked) = validator(&keys);
    let sd_jwt = issue(&keys).await;

    for (index, failed, other) in [(0, "ES256", MlDsa65), (1, "ML-DSA-65", ES256)] {
        let tampered = tampered(&sd_jwt, index);
        // The signatures are verified in their order, up to the first that fails.
        let expected = [
            [("ES256", Failed), ("ML-DSA-65", NotExamined)],
            [("ES256", Verified), ("ML-DSA-65", Failed)],
        ][index];

        // Both count: one bad signature refuses the credential, though the other verifies.
        for options in [options(), accepting([ES256, MlDsa65])] {
            let error = validator
                .validate_json(&tampered, &options)
                .await
                .unwrap_err();
            assert_eq!(
                error.to_string(),
                format!(
                    "signature {index} in \"{failed}\" did not validate: signature: signature verification failed"
                )
            );
            let results = signatures(error);
            assert_eq!(fared(&results), expected);
            assert!(is_invalid_signature(failure(&results, index)));
            // No key is looked for once a signature has failed.
            assert_eq!(asked.take().len(), index + 1);
        }

        // Only the tampered one counts.
        let mut alone = [("ES256", Ignored), ("ML-DSA-65", Ignored)];
        alone[index].1 = Failed;
        let own = sd_jwt.signatures()[index].alg().unwrap();
        let results = signatures(
            validator
                .validate_json(&tampered, &accepting([own]))
                .await
                .unwrap_err(),
        );
        assert_eq!(fared(&results), alone);
        assert_eq!(asked.take().len(), 1);

        // Only the other one counts: the tampered signature is ignored, as any signature in
        // an algorithm the verifier does not accept is.
        let mut ignored = [("ES256", Verified), ("ML-DSA-65", Verified)];
        ignored[index].1 = Ignored;
        let validated = validator
            .validate_json(&tampered, &accepting([other]))
            .await
            .unwrap();
        assert_eq!(fared(&validated.signatures), ignored);
        assert_eq!(asked.take().len(), 1);
    }

    // A changed payload is covered by neither signature.
    let forged = changed(&sd_jwt, "/payload", |payload| {
        let mut claims: Value = serde_json::from_slice(&decode(payload.as_str().unwrap())).unwrap();
        claims["iat"] = json!(1_683_000_001);
        *payload = json!(encode(claims.to_string().as_bytes()));
    });
    for (options, expected) in [
        (options(), [("ES256", Failed), ("ML-DSA-65", NotExamined)]),
        (
            accepting([ES256]),
            [("ES256", Failed), ("ML-DSA-65", Ignored)],
        ),
        (
            accepting([MlDsa65]),
            [("ES256", Ignored), ("ML-DSA-65", Failed)],
        ),
    ] {
        let error = validator
            .validate_json(&forged, &options)
            .await
            .unwrap_err();
        if expected[0].1 == Failed {
            assert_eq!(
                error.to_string(),
                "signature 0 in \"ES256\" did not validate: signature: signature verification failed"
            );
        }
        let results = signatures(error);
        assert_eq!(fared(&results), expected);
        for (index, (_, fared)) in expected.iter().enumerate() {
            if *fared == Failed {
                assert!(is_invalid_signature(failure(&results, index)));
            }
        }
    }
}

#[tokio::test]
async fn the_order_of_the_signatures_does_not_matter_to_them() {
    let keys = keys().await;
    let (validator, _) = validator(&keys);
    let sd_jwt = issue(&keys).await;

    let swapped = swapped(&sd_jwt);

    assert_eq!(swapped.disclosures(), sd_jwt.disclosures());
    assert_eq!(
        swapped.signatures()[0].protected(),
        sd_jwt.signatures()[1].protected()
    );
    assert_eq!(
        swapped.signatures()[0].signature(),
        sd_jwt.signatures()[1].signature()
    );
    let validated = validator.validate_json(&swapped, &options()).await.unwrap();
    assert_eq!(
        fared(&validated.signatures),
        [("ML-DSA-65", Verified), ("ES256", Verified)]
    );
    assert_eq!(validated.issuer_key, did_url(keys.ml_dsa.kid().unwrap()));
    assert_eq!(validated.credential.header().alg, MlDsa65);
    let validated = validator
        .validate_json(&swapped, &accepting([ES256]))
        .await
        .unwrap();
    assert_eq!(
        fared(&validated.signatures),
        [("ML-DSA-65", Ignored), ("ES256", Verified)]
    );
    assert_eq!(validated.issuer_key, did_url(keys.es256.kid().unwrap()));
}

#[tokio::test]
async fn a_signature_moved_to_another_entry_fails() {
    let keys = keys().await;
    let (validator, _) = validator(&keys);
    let sd_jwt = issue(&keys).await;
    let invalid_length = |error: &SdJwtValidationError, expected: usize, actual: usize| {
        assert!(
            matches!(
                error,
                SdJwtValidationError::Validation(ValidationError::Signature(
                    VerificationError::InvalidSignatureLength { expected: e, actual: a }
                )) if (*e, *a) == (expected, actual)
            ),
            "{error:?}"
        );
    };

    // Each signature value under the other's protected header. What the ES256 entry is
    // refused for depends on the first byte of the value it got: one that starts like a DER
    // `SEQUENCE` is reported as DER encoded, any other for its length. An ML-DSA signature
    // starts with any byte, so both first bytes are set here.
    for first_byte in [0x00, 0x30] {
        let moved = changed(&sd_jwt, "/signatures", |signatures| {
            let mut ml_dsa = decode(signatures[1]["signature"].as_str().unwrap());
            ml_dsa[0] = first_byte;
            signatures[1]["signature"] = signatures[0]["signature"].take();
            signatures[0]["signature"] = json!(encode(&ml_dsa));
        });

        let results = signatures(
            validator
                .validate_json(&moved, &options())
                .await
                .unwrap_err(),
        );
        assert_eq!(
            fared(&results),
            [("ES256", Failed), ("ML-DSA-65", NotExamined)]
        );
        if first_byte == 0x30 {
            assert!(matches!(
                failure(&results, 0),
                SdJwtValidationError::Validation(ValidationError::Signature(
                    VerificationError::DerEncodedSignature
                ))
            ));
        } else {
            invalid_length(failure(&results, 0), 64, 3309);
        }
        // A verifier of one algorithm is not fooled either.
        let results = signatures(
            validator
                .validate_json(&moved, &accepting([ES256]))
                .await
                .unwrap_err(),
        );
        assert_eq!(fared(&results), [("ES256", Failed), ("ML-DSA-65", Ignored)]);
        let results = signatures(
            validator
                .validate_json(&moved, &accepting([MlDsa65]))
                .await
                .unwrap_err(),
        );
        assert_eq!(fared(&results), [("ES256", Ignored), ("ML-DSA-65", Failed)]);
        invalid_length(failure(&results, 1), 3309, 64);
    }

    // The protected headers exchanged, each signature staying where it was: the same.
    let exchanged = changed(&sd_jwt, "/signatures", |signatures| {
        let first = signatures[0]["protected"].take();
        signatures[0]["protected"] = signatures[1]["protected"].take();
        signatures[1]["protected"] = first;
    });
    let results = signatures(
        validator
            .validate_json(&exchanged, &options())
            .await
            .unwrap_err(),
    );
    assert_eq!(
        fared(&results),
        [("ML-DSA-65", Failed), ("ES256", NotExamined)]
    );
    invalid_length(failure(&results, 0), 3309, 64);

    // The ES256 signature copied over the ML-DSA entry's, as if both keys had signed.
    let copied = changed(&sd_jwt, "/signatures", |signatures| {
        signatures[1]["signature"] = signatures[0]["signature"].clone();
    });
    let results = signatures(
        validator
            .validate_json(&copied, &options())
            .await
            .unwrap_err(),
    );
    assert_eq!(
        fared(&results),
        [("ES256", Verified), ("ML-DSA-65", Failed)]
    );
    invalid_length(failure(&results, 1), 3309, 64);
}

#[tokio::test]
async fn two_signatures_in_one_algorithm_must_both_verify() {
    let keys = keys().await;
    let (validator, asked) = validator(&keys);
    let sd_jwt = builder()
        .sign_json(&[&keys.es256, &keys.second_es256])
        .await
        .unwrap();

    for options in [options(), accepting([ES256])] {
        let validated = validator.validate_json(&sd_jwt, &options).await.unwrap();
        assert_eq!(
            fared(&validated.signatures),
            [("ES256", Verified), ("ES256", Verified)]
        );
        assert_eq!(asked.take().len(), 2);
        assert_eq!(
            validated.signatures[1].kid.as_deref(),
            keys.second_es256.kid()
        );
    }
    for index in [0, 1] {
        let results = signatures(
            validator
                .validate_json(&tampered(&sd_jwt, index), &accepting([ES256]))
                .await
                .unwrap_err(),
        );
        let expected = [
            [("ES256", Failed), ("ES256", NotExamined)],
            [("ES256", Verified), ("ES256", Failed)],
        ][index];
        assert_eq!(fared(&results), expected);
        assert!(is_invalid_signature(failure(&results, index)));
    }
    // The same signature twice is no second signature: under the other key's `kid` it fails.
    let repeated = changed(&sd_jwt, "/signatures", |signatures| {
        signatures[1]["signature"] = signatures[0]["signature"].clone();
    });
    let results = signatures(
        validator
            .validate_json(&repeated, &options())
            .await
            .unwrap_err(),
    );
    assert_eq!(fared(&results), [("ES256", Verified), ("ES256", Failed)]);
    assert!(is_invalid_signature(failure(&results, 1)));
    // Nothing accepts it.
    let results = signatures(
        validator
            .validate_json(&sd_jwt, &accepting([MlDsa65]))
            .await
            .unwrap_err(),
    );
    assert_eq!(fared(&results), [("ES256", Ignored), ("ES256", Ignored)]);
}

#[tokio::test]
async fn a_signature_of_another_issuer_does_not_count_for_this_one() {
    let keys = keys().await;
    let (validator, asked) = validator(&keys);
    // The second signature is a valid one, by the key of another issuer under its own `kid`.
    let sd_jwt = builder()
        .sign_json(&[&keys.es256, &keys.stranger])
        .await
        .unwrap();
    assert_eq!(sd_jwt.signatures()[1].protected_kid(), keys.stranger.kid());

    for options in [options(), accepting([ES256, MlDsa65]), accepting([MlDsa65])] {
        let results = signatures(
            validator
                .validate_json(&sd_jwt, &options)
                .await
                .unwrap_err(),
        );
        assert_eq!(results[1].kid.as_deref(), keys.stranger.kid());
        assert!(
            matches!(
                failure(&results, 1),
                SdJwtValidationError::Validation(ValidationError::IssuerMismatch { issuer, key })
                    if issuer.as_str() == ISSUER && **key == did_url(keys.stranger.kid().unwrap())
            ),
            "{results:?}"
        );
    }
    asked.take();

    // A verifier that does not accept its algorithm ignores it: it is not verified, so its
    // `kid` is a claim nobody signed, and nothing is concluded from it.
    let validated = validator
        .validate_json(&sd_jwt, &accepting([ES256]))
        .await
        .unwrap();
    assert_eq!(
        fared(&validated.signatures),
        [("ES256", Verified), ("ML-DSA-65", Ignored)]
    );
    assert_eq!(asked.take().len(), 1);
    assert_eq!(validated.signatures[1].kid.as_deref(), keys.stranger.kid());

    // The stranger's signature under a `kid` of this issuer: the issuer's key does not verify
    // it.
    let renamed = keys.stranger.clone().with_kid(keys.ml_dsa.kid().unwrap());
    let sd_jwt = builder().sign_json(&[&keys.es256, &renamed]).await.unwrap();
    let results = signatures(
        validator
            .validate_json(&sd_jwt, &options())
            .await
            .unwrap_err(),
    );
    assert_eq!(
        fared(&results),
        [("ES256", Verified), ("ML-DSA-65", Failed)]
    );
    assert!(is_invalid_signature(failure(&results, 1)));

    // A credential the stranger signs alone in the issuer's name validates nowhere.
    let sd_jwt = builder().sign_json(&[&keys.stranger]).await.unwrap();
    for options in [options(), accepting([MlDsa65])] {
        let results = signatures(
            validator
                .validate_json(&sd_jwt, &options)
                .await
                .unwrap_err(),
        );
        assert_eq!(fared(&results), [("ML-DSA-65", Failed)]);
        assert!(matches!(
            failure(&results, 0),
            SdJwtValidationError::Validation(ValidationError::IssuerMismatch { .. })
        ));
    }
}

#[tokio::test]
async fn more_signatures_than_the_bound_are_refused() {
    let store = Arc::new(InMemoryKeyStore::with_seed([9; 32]));
    let mut nine = Vec::new();
    for index in 0..9 {
        nine.push(
            signer(
                &store,
                KeyType::P256,
                ES256,
                &format!("{ISSUER}#key-{index}"),
            )
            .await,
        );
    }
    let signers: Vec<&dyn Signer> = nine.iter().map(|signer| signer as &dyn Signer).collect();

    assert_eq!(JsonJws::MAX_SIGNATURES, 8);
    assert!(matches!(
        builder().sign_json(&signers).await,
        Err(SdJwtVcError::SdJwt(SdJwtError::Jws(
            JwsError::TooManySignatures { count: 9, max: 8 }
        )))
    ));
    let eight = builder().sign_json(&signers[..8]).await.unwrap();
    let (resolver, asked) = RecordingRoles::new(DocumentKeyResolver::new(document(
        ISSUER,
        &nine.iter().collect::<Vec<_>>(),
    )));
    let validator = SdJwtCredentialValidator::new(resolver, DefaultVerifier);
    let validated = validator.validate_json(&eight, &options()).await.unwrap();
    assert_eq!(validated.signatures.len(), 8);
    assert!(
        validated
            .signatures
            .iter()
            .all(|result| matches!(result.outcome, SignatureOutcome::Verified(_)))
    );
    assert_eq!(asked.take().len(), 8);

    // A ninth signature appended to the serialization is refused before anything is
    // validated.
    let mut value = serde_json::to_value(&eight).unwrap();
    let ninth = value["signatures"][7].clone();
    value["signatures"].as_array_mut().unwrap().push(ninth);
    assert!(matches!(
        SdJwtJson::parse(&value.to_string()),
        Err(SdJwtError::Jws(JwsError::TooManySignatures {
            count: 9,
            max: 8
        }))
    ));
}

// ---------------------------------------------------------------------------------------------
// Presenting
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_presentation_with_key_binding_validates() {
    let keys = keys().await;
    let (validator, _) = validator(&keys);
    let sd_jwt = issue(&keys).await;
    let presented = present(&sd_jwt).await;

    for options in [
        options(),
        accepting([ES256]),
        accepting([MlDsa65]),
        accepting([ES256, MlDsa65]),
    ] {
        let validated = validator
            .validate_json(&presented, &with_key_binding(options))
            .await
            .unwrap();

        // The selected disclosure is applied, the other claim stays concealed.
        assert_eq!(validated.credential.payload()["given_name"], "John");
        assert!(!validated.credential.payload().contains_key("family_name"));
        let claims = validated.key_binding.unwrap();
        assert_eq!(claims.additional["nonce"], NONCE);
        assert_eq!(
            claims.additional["sd_hash"],
            presented.sd_hash(presented.hash_algorithm().unwrap())
        );
        let (reference, key) = validated.holder_key.unwrap();
        assert_eq!(key, holder().signer.public_jwk());
        assert!(matches!(reference, KeyReference::Jwk(_)));
    }

    // Required and absent; present and not asked for.
    assert!(matches!(
        validator
            .validate_json(&sd_jwt, &with_key_binding(options()))
            .await
            .unwrap_err(),
        SdJwtValidationError::KeyBindingRequired
    ));
    let validated = validator
        .validate_json(&presented, &options())
        .await
        .unwrap();
    assert!(validated.key_binding.is_none());

    // The key binding JWT's own checks: the nonce, and its own list of algorithms.
    let wrong_nonce = options().with_key_binding(
        KeyBindingOptions::new(AUDIENCE, "another").with_time(TimeOptions::at(now())),
    );
    assert!(matches!(
        validator
            .validate_json(&presented, &wrong_nonce)
            .await
            .unwrap_err(),
        SdJwtValidationError::Validation(ValidationError::NonceMismatch { .. })
    ));
    let ml_dsa_holder = accepting([ES256, MlDsa65]).with_key_binding(
        KeyBindingOptions::new(AUDIENCE, NONCE)
            .with_time(TimeOptions::at(now()))
            .with_accepted_algorithms([MlDsa65]),
    );
    assert!(matches!(
        validator
            .validate_json(&presented, &ml_dsa_holder)
            .await
            .unwrap_err(),
        SdJwtValidationError::DisallowedKeyBindingAlgorithm(ES256)
    ));
}

#[tokio::test]
async fn the_key_binding_holds_for_the_presentation_it_was_signed_over() {
    let keys = keys().await;
    let (validator, _) = validator(&keys);
    let sd_jwt = issue(&keys).await;
    let presented = present(&sd_jwt).await;
    let kb_jwt = presented.key_binding_jwt().unwrap().clone();
    let sd_hash_mismatch = |error: SdJwtValidationError| {
        assert!(
            matches!(error, SdJwtValidationError::SdHashMismatch { .. }),
            "{error:?}"
        );
    };

    // Over another selection of disclosures.
    let other = sd_jwt
        .disclose(&[claim_path!["family_name"]])
        .unwrap()
        .with_key_binding(kb_jwt.clone());
    sd_hash_mismatch(
        validator
            .validate_json(&other, &with_key_binding(options()))
            .await
            .unwrap_err(),
    );

    // With the signatures in the other order: both still verify, and the `sd_hash`, taken
    // over the first one (RFC 9901 §8.1), no longer matches.
    let reordered = swapped(&presented);
    assert_eq!(reordered.key_binding_jwt(), Some(&kb_jwt));
    let validated = validator
        .validate_json(&reordered, &options())
        .await
        .unwrap();
    assert_eq!(
        fared(&validated.signatures),
        [("ML-DSA-65", Verified), ("ES256", Verified)]
    );
    for options in [options(), accepting([ES256]), accepting([MlDsa65])] {
        sd_hash_mismatch(
            validator
                .validate_json(&reordered, &with_key_binding(options))
                .await
                .unwrap_err(),
        );
    }

    // With the first signature tampered and ignored: the payload is still the issuer's, by
    // the ML-DSA signature, but this is not the presentation the holder signed.
    sd_hash_mismatch(
        validator
            .validate_json(
                &tampered(&presented, 0),
                &with_key_binding(accepting([MlDsa65])),
            )
            .await
            .unwrap_err(),
    );

    // The second signature is not covered: the binding holds without it, and with it
    // tampered and ignored.
    let alone = changed(&presented, "/signatures", |signatures| {
        signatures.as_array_mut().unwrap().pop();
    });
    validator
        .validate_json(&alone, &with_key_binding(options()))
        .await
        .unwrap();
    validator
        .validate_json(
            &tampered(&presented, 1),
            &with_key_binding(accepting([ES256])),
        )
        .await
        .unwrap();

    // The compact SD-JWT+KB of the first signature validates as one, with the same binding.
    let compact = presented.to_compact(0).unwrap();
    let validated = validator
        .validate(&compact, &with_key_binding(options()))
        .await
        .unwrap();
    assert_eq!(fared(&validated.signatures), [("ES256", Verified)]);
    assert_eq!(validated.signatures[0].kid.as_deref(), keys.es256.kid());
    // The compact SD-JWT of the second has no key binding JWT to offer.
    let second = presented.to_compact(1).unwrap();
    validator.validate(&second, &options()).await.unwrap();
    assert!(matches!(
        validator
            .validate(&second, &with_key_binding(options()))
            .await
            .unwrap_err(),
        SdJwtValidationError::KeyBindingRequired
    ));
}

#[tokio::test]
async fn what_is_wrong_with_the_credential_is_reported_as_itself() {
    let keys = keys().await;
    let (validator, asked) = validator(&keys);
    let sd_jwt = issue(&keys).await;

    // Expired at the validation time: an error of the credential, not of a signature.
    let later = SdJwtValidationOptions::new().with_time(TimeOptions::at(
        Timestamp::from_unix_seconds(1_883_000_001).unwrap(),
    ));
    assert!(matches!(
        validator.validate_json(&sd_jwt, &later).await.unwrap_err(),
        SdJwtValidationError::Validation(ValidationError::Expired { .. })
    ));
    asked.take();

    // A disclosure of nothing in the payload is wrong under every signature alike: the error
    // is the one a compact SD-JWT gives, and no key is looked for.
    let stray = changed(&sd_jwt, "/signatures/0/header/disclosures", |disclosures| {
        disclosures
            .as_array_mut()
            .unwrap()
            .push(json!(encode(br#"["salt","nickname","Jo"]"#)));
    });
    for options in [options(), accepting([ES256]), accepting([MlDsa65])] {
        let error = validator.validate_json(&stray, &options).await.unwrap_err();
        assert!(
            matches!(
                &error,
                SdJwtValidationError::Credential(SdJwtVcError::SdJwt(
                    SdJwtError::UnusedDisclosure(_)
                ))
            ),
            "{error:?}"
        );
        assert_eq!(asked.take().len(), 0);
    }
    let compact = validator
        .validate(&stray.to_compact(0).unwrap(), &options())
        .await
        .unwrap_err();
    assert!(matches!(
        compact,
        SdJwtValidationError::Credential(SdJwtVcError::SdJwt(SdJwtError::UnusedDisclosure(_)))
    ));

    // The same for a claim the credential type refuses.
    let claims = {
        let mut claims = builder().claims().to_map();
        claims.remove("vct");
        claims
    };
    let headers = [
        JwsHeader::for_signer(&keys.es256).with_typ(TYP),
        JwsHeader::for_signer(&keys.ml_dsa).with_typ(TYP),
    ];
    let untyped = SdJwtBuilder::new(claims)
        .sign_json(&[(&headers[0], &keys.es256), (&headers[1], &keys.ml_dsa)])
        .await
        .unwrap();
    let error = validator
        .validate_json(&untyped, &options())
        .await
        .unwrap_err();
    assert!(
        matches!(
            &error,
            SdJwtValidationError::Credential(SdJwtVcError::Claims(_))
        ),
        "{error:?}"
    );
    assert_eq!(asked.take().len(), 0);
}

/// The same for a VCDM credential: what is wrong with the payload is wrong under every
/// signature alike.
#[tokio::test]
async fn what_is_wrong_with_a_vcdm_credential_is_reported_as_itself() {
    let keys = keys().await;
    let (validator, asked) = validator(&keys);
    // A payload that is no VCDM 2.0 credential, under two headers that type it as one.
    let claims = json!({"iss": ISSUER, "iat": issued_at().unix_seconds()});
    let headers = [
        JwsHeader::for_signer(&keys.es256).with_typ(SdJwtCredentialV2::TYP),
        JwsHeader::for_signer(&keys.ml_dsa).with_typ(SdJwtCredentialV2::TYP),
    ];
    let sd_jwt = SdJwtBuilder::new(claims.as_object().unwrap().clone())
        .sign_json(&[(&headers[0], &keys.es256), (&headers[1], &keys.ml_dsa)])
        .await
        .unwrap();
    let error = validator
        .validate_json_v2(&sd_jwt, &options())
        .await
        .unwrap_err();
    assert!(
        matches!(
            &error,
            SdJwtValidationError::CredentialV2(error)
                if !matches!(error, SdJwtCredentialV2Error::UnexpectedTyp(_))
        ),
        "{error:?}"
    );
    assert_eq!(asked.take().len(), 0);
}

// ---------------------------------------------------------------------------------------------
// Headers
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn each_counting_signature_passes_the_header_checks_of_a_compact_sd_jwt() {
    let keys = keys().await;
    let (validator, asked) = validator(&keys);
    let es256_alone = builder().sign_json(&[&keys.es256]).await.unwrap();
    // The ML-DSA signature under a header with `typ`, or without one.
    let sign = |typ: Option<&'static str>| {
        let mut header = json!({"alg": "ML-DSA-65", "kid": keys.ml_dsa.kid().unwrap()});
        if let Some(typ) = typ {
            header["typ"] = json!(typ);
        }
        let (es256_alone, ml_dsa) = (&es256_alone, &keys.ml_dsa);
        async move { cosigned(es256_alone, &header, ml_dsa).await }
    };
    validator
        .validate_json(&sign(Some(TYP)).await, &options())
        .await
        .unwrap();
    asked.take();

    // The second signature's protected header has another `typ`, or none.
    for typ in [Some("jwt"), None] {
        let sd_jwt = sign(typ).await;
        for (options, expected) in [
            (options(), [NotExamined, Failed]),
            (accepting([MlDsa65]), [Ignored, Failed]),
        ] {
            let results = signatures(
                validator
                    .validate_json(&sd_jwt, &options)
                    .await
                    .unwrap_err(),
            );
            assert_eq!(
                fared(&results)
                    .iter()
                    .map(|(_, fared)| *fared)
                    .collect::<Vec<_>>(),
                expected
            );
            let error = failure(&results, 1);
            match typ {
                Some(typ) => assert!(
                    matches!(
                        error,
                        SdJwtValidationError::Credential(SdJwtVcError::UnexpectedTyp(found)) if found == typ
                    ),
                    "{error:?}"
                ),
                None => assert!(
                    matches!(
                        error,
                        SdJwtValidationError::Credential(SdJwtVcError::MissingTyp)
                    ),
                    "{error:?}"
                ),
            }
            // The signature was refused for its `typ` before any key was looked for, the
            // key of the signature before it included.
            assert_eq!(asked.take().len(), 0);
        }
        let validated = validator
            .validate_json(&sd_jwt, &accepting([ES256]))
            .await
            .unwrap();
        assert_eq!(
            fared(&validated.signatures),
            [("ES256", Verified), ("ML-DSA-65", Ignored)]
        );
        asked.take();
    }

    // The pre-standard `typ` on one signature, when the options reject it.
    let sd_jwt = sign(Some(LEGACY_TYP)).await;
    validator.validate_json(&sd_jwt, &options()).await.unwrap();
    let results = signatures(
        validator
            .validate_json(&sd_jwt, &options().rejecting_legacy_typ())
            .await
            .unwrap_err(),
    );
    assert_eq!(
        fared(&results),
        [("ES256", NotExamined), ("ML-DSA-65", Failed)]
    );
    assert!(matches!(
        failure(&results, 1),
        SdJwtValidationError::LegacyTyp
    ));
    validator
        .validate_json(&sd_jwt, &accepting([ES256]).rejecting_legacy_typ())
        .await
        .unwrap();
}

#[tokio::test]
async fn a_kid_may_stand_in_the_unprotected_header_and_nothing_else_may() {
    let keys = keys().await;
    let (validator, _) = validator(&keys);
    // Signed without a `kid` in the protected headers, as the example of RFC 9901 §8.3 is.
    let claims = builder().claims().to_map();
    let header = JwsHeader::new(ES256).with_typ(TYP);
    let unnamed = SdJwtBuilder::new(claims)
        .conceal(["given_name"])
        .sign_json(&[(&header, &keys.es256)])
        .await
        .unwrap();
    let unnamed = cosigned(
        &unnamed,
        &json!({"alg": "ML-DSA-65", "typ": TYP}),
        &keys.ml_dsa,
    )
    .await;
    let with_unprotected = |parameters: [Value; 2]| {
        let mut jws = unnamed.jws().clone();
        for (index, parameters) in parameters.iter().enumerate() {
            for (name, value) in parameters.as_object().unwrap() {
                jws.set_unprotected(index, name, value.clone()).unwrap();
            }
        }
        SdJwtJson::from_jws(jws).unwrap()
    };

    // No signature names its key: each fails before any key is looked for.
    let results = signatures(
        validator
            .validate_json(&unnamed, &options())
            .await
            .unwrap_err(),
    );
    assert_eq!(fared(&results), [("ES256", Failed), ("ML-DSA-65", Failed)]);
    for index in 0..2 {
        assert!(matches!(
            failure(&results, index),
            SdJwtValidationError::Validation(ValidationError::KeyReference(_))
        ));
    }
    let results = signatures(
        validator
            .validate_json(&unnamed, &accepting([MlDsa65]))
            .await
            .unwrap_err(),
    );
    assert!(matches!(
        failure(&results, 1),
        SdJwtValidationError::Validation(ValidationError::KeyReference(_))
    ));

    // Named in the unprotected headers: the keys are found, verify, and belong to the issuer.
    let named = with_unprotected([
        json!({"kid": keys.es256.kid().unwrap()}),
        json!({"kid": keys.ml_dsa.kid().unwrap()}),
    ]);
    assert_eq!(named.disclosures().len(), 1);
    let validated = validator.validate_json(&named, &options()).await.unwrap();
    assert_eq!(
        fared(&validated.signatures),
        [("ES256", Verified), ("ML-DSA-65", Verified)]
    );
    assert_eq!(validated.signatures[1].kid.as_deref(), keys.ml_dsa.kid());
    assert_eq!(validated.issuer_key, did_url(keys.es256.kid().unwrap()));
    // A relative `kid` is one of the issuer, as in a protected header.
    let relative = with_unprotected([json!({"kid": "#es256"}), json!({"kid": "#ml-dsa-65"})]);
    validator
        .validate_json(&relative, &options())
        .await
        .unwrap();

    // An unprotected `kid` is not signed, and pointing it elsewhere gains nothing: the key
    // must verify the signature and belong to the issuer.
    let crossed = with_unprotected([
        json!({"kid": keys.second_es256.kid().unwrap()}),
        json!({"kid": keys.stranger.kid().unwrap()}),
    ]);
    let results = signatures(
        validator
            .validate_json(&crossed, &options())
            .await
            .unwrap_err(),
    );
    assert_eq!(
        fared(&results),
        [("ES256", Failed), ("ML-DSA-65", NotExamined)]
    );
    assert!(is_invalid_signature(failure(&results, 0)));
    // The key of another issuer does not verify the issuer's signature: that is what the
    // second one is refused for, before the key is held against the issuer.
    let results = signatures(
        validator
            .validate_json(&crossed, &accepting([MlDsa65]))
            .await
            .unwrap_err(),
    );
    assert_eq!(fared(&results), [("ES256", Ignored), ("ML-DSA-65", Failed)]);
    assert!(is_invalid_signature(failure(&results, 1)));

    // A parameter of the protected header cannot be repeated in the unprotected one.
    assert!(matches!(
        unnamed.jws().clone().set_unprotected(1, "typ", json!(TYP)),
        Err(JwsError::DuplicateHeaderParameter(name)) if name == "typ"
    ));
    // Any other unprotected parameter refuses the signature that carries it.
    for (name, value) in [
        ("cty", json!("example")),
        (
            "jwk",
            serde_json::to_value(keys.es256.public_jwk()).unwrap(),
        ),
        ("x5c", json!(["AA"])),
        ("jku", json!("https://issuer.example/keys")),
        ("x", json!(1)),
    ] {
        let extended = with_unprotected([
            json!({"kid": keys.es256.kid().unwrap()}),
            json!({"kid": keys.ml_dsa.kid().unwrap(), name: value}),
        ]);
        let results = signatures(
            validator
                .validate_json(&extended, &options())
                .await
                .unwrap_err(),
        );
        assert_eq!(
            fared(&results),
            [("ES256", NotExamined), ("ML-DSA-65", Failed)],
            "{name}"
        );
        let error = failure(&results, 1);
        assert!(
            matches!(error, SdJwtValidationError::UnprotectedHeaderParameter(found) if found == name),
            "{name}: {error:?}"
        );
        assert_eq!(
            error.to_string(),
            format!("unprotected header parameter \"{name}\" is not accepted")
        );
        // On a signature that does not count, it is not looked at.
        validator
            .validate_json(&extended, &accepting([ES256]))
            .await
            .unwrap();
    }
    let not_a_string = with_unprotected([
        json!({"kid": [keys.es256.kid().unwrap()]}),
        json!({"kid": keys.ml_dsa.kid().unwrap()}),
    ]);
    let results = signatures(
        validator
            .validate_json(&not_a_string, &options())
            .await
            .unwrap_err(),
    );
    assert!(matches!(
        failure(&results, 0),
        SdJwtValidationError::UnprotectedHeaderParameter(name) if name == "kid"
    ));
}

#[tokio::test]
async fn a_signature_in_an_unknown_algorithm_is_ignored_under_a_list_and_fails_without() {
    let keys = keys().await;
    let (validator, asked) = validator(&keys);
    let sd_jwt = issue(&keys).await;
    let protected = encode(
        json!({"alg": "SLH-DSA-SHA2-128s", "typ": TYP, "kid": format!("{ISSUER}#slh-dsa")})
            .to_string()
            .as_bytes(),
    );
    let extended = changed(&sd_jwt, "/signatures", |signatures| {
        signatures
            .as_array_mut()
            .unwrap()
            .push(json!({"protected": protected, "signature": encode(&[0; 7856])}));
    });
    assert_eq!(extended.signatures()[2].alg(), None);

    // A verifier with a list accepts what it lists, and this is not among it.
    for (options, expected) in [
        (accepting([ES256, MlDsa65]), [Verified, Verified, Ignored]),
        (accepting([ES256]), [Verified, Ignored, Ignored]),
    ] {
        let validated = validator.validate_json(&extended, &options).await.unwrap();
        let fared = fared(&validated.signatures);
        assert_eq!(
            fared.iter().map(|(_, fared)| *fared).collect::<Vec<_>>(),
            expected
        );
        assert_eq!(fared[2].0, "SLH-DSA-SHA2-128s");
        assert_eq!(
            validated.signatures[2].kid.as_deref(),
            Some("did:web:issuer.example#slh-dsa")
        );
    }
    asked.take();

    // Without a list every signature must verify, and this one cannot be.
    let results = signatures(
        validator
            .validate_json(&extended, &options())
            .await
            .unwrap_err(),
    );
    assert_eq!(
        fared(&results),
        [
            ("ES256", NotExamined),
            ("ML-DSA-65", NotExamined),
            ("SLH-DSA-SHA2-128s", Failed)
        ]
    );
    assert!(matches!(
        failure(&results, 2),
        SdJwtValidationError::Validation(ValidationError::Jws(JwsError::UnsupportedAlgorithm(alg)))
            if alg == "SLH-DSA-SHA2-128s"
    ));
    // It cannot be verified, which is known before the key of any signature is looked for.
    assert_eq!(asked.take().len(), 0);
    // A verifier that wants signatures in algorithms of other builds ignored lists the ones
    // this build knows.
    let validated = validator
        .validate_json(&extended, &accepting(JwsAlgorithm::ALL))
        .await
        .unwrap();
    assert_eq!(
        fared(&validated.signatures),
        [
            ("ES256", Verified),
            ("ML-DSA-65", Verified),
            ("SLH-DSA-SHA2-128s", Ignored)
        ]
    );

    // A critical header parameter this crate does not understand fails the signature that
    // counts, and is not looked at on one that does not.
    let critical = encode(
        json!({"alg": "ES256", "typ": TYP, "kid": keys.es256.kid().unwrap(), "crit": ["x"], "x": 1})
            .to_string()
            .as_bytes(),
    );
    let extended = changed(&sd_jwt, "/signatures/0", |signature| {
        signature["protected"] = json!(critical);
    });
    let results = signatures(
        validator
            .validate_json(&extended, &options())
            .await
            .unwrap_err(),
    );
    assert_eq!(
        fared(&results),
        [("ES256", Failed), ("ML-DSA-65", NotExamined)]
    );
    assert!(matches!(
        failure(&results, 0),
        SdJwtValidationError::Validation(ValidationError::Jws(JwsError::UnsupportedCritical(_)))
    ));
    validator
        .validate_json(&extended, &accepting([MlDsa65]))
        .await
        .unwrap();
}

// ---------------------------------------------------------------------------------------------
// Serializations and builders
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_flattened_sd_jwt_validates_like_the_compact_one_it_was_made_from() {
    let keys = keys().await;
    let (validator, _) = validator(&keys);
    let credential = builder().sign(&keys.ml_dsa).await.unwrap();
    let presented = credential
        .disclose(&[claim_path!["given_name"]])
        .unwrap()
        .sign_key_binding(&KeyBinding::new(AUDIENCE, NONCE, now()), &holder().signer)
        .await
        .unwrap();
    let compact = validator
        .validate(presented.sd_jwt(), &with_key_binding(options()))
        .await
        .unwrap();
    assert_eq!(fared(&compact.signatures), [("ML-DSA-65", Verified)]);

    // The key binding JWT made for the compact serialization holds for the flattened one.
    let flattened = SdJwtJson::from_compact(presented.sd_jwt()).unwrap();
    assert!(flattened.jws().is_flattened());
    let validated = validator
        .validate_json(&flattened, &with_key_binding(options()))
        .await
        .unwrap();

    assert_eq!(fared(&validated.signatures), [("ML-DSA-65", Verified)]);
    assert_eq!(validated.issuer_key, compact.issuer_key);
    assert_eq!(validated.credential.claims(), compact.credential.claims());
    assert_eq!(validated.key_binding, compact.key_binding);
    assert_eq!(validated.holder_key, compact.holder_key);

    // One signature in an algorithm that is not accepted: a disallowed algorithm in both
    // serializations, flattened or general.
    assert!(matches!(
        validator
            .validate(presented.sd_jwt(), &accepting([ES256]))
            .await
            .unwrap_err(),
        SdJwtValidationError::Validation(ValidationError::DisallowedAlgorithm(MlDsa65))
    ));
    for sd_jwt in [flattened.clone(), flattened.clone().into_general()] {
        for options in [accepting([ES256]), accepting([])] {
            let error = validator
                .validate_json(&sd_jwt, &options)
                .await
                .unwrap_err();
            assert!(
                matches!(
                    error,
                    SdJwtValidationError::Validation(ValidationError::DisallowedAlgorithm(MlDsa65))
                ),
                "{error:?}"
            );
        }
    }
    // In an algorithm this crate does not know, under a list: the error of the compact
    // serialization, which does not decode such a JWS.
    let unknown = changed(&flattened, "/protected", |protected| {
        *protected = json!(encode(br#"{"alg":"SLH-DSA-SHA2-128s","typ":"dc+sd-jwt"}"#));
    });
    let error = validator
        .validate_json(&unknown, &accepting([ES256]))
        .await
        .unwrap_err();
    assert!(
        matches!(
            &error,
            SdJwtValidationError::Validation(ValidationError::Jws(
                JwsError::UnsupportedAlgorithm(alg)
            )) if alg == "SLH-DSA-SHA2-128s"
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_kid_given_to_the_builder_names_one_signer_only() {
    let keys = keys().await;
    let (validator, _) = validator(&keys);
    let unnamed = keys.es256.clone().with_kid("unused");

    let one = builder()
        .with_kid(keys.es256.kid().unwrap())
        .sign_json(&[&unnamed])
        .await
        .unwrap();
    assert_eq!(one.signatures()[0].protected_kid(), keys.es256.kid());
    validator.validate_json(&one, &options()).await.unwrap();

    let error = builder()
        .with_kid(keys.es256.kid().unwrap())
        .sign_json(&[&keys.es256, &keys.ml_dsa])
        .await
        .unwrap_err();
    assert!(
        matches!(&error, SdJwtVcError::SdJwt(SdJwtError::Format(reason)) if reason.contains("2 signers")),
        "{error:?}"
    );
    assert!(matches!(
        builder().sign_json(&[]).await,
        Err(SdJwtVcError::SdJwt(SdJwtError::Jws(
            JwsError::InvalidJsonSerialization { .. }
        )))
    ));
    // Claims `sign` refuses are refused before anything is signed.
    assert!(matches!(
        SdJwtVcBuilder::new(VCT)
            .with_aka_vct(VCT)
            .sign_json(&[&keys.es256])
            .await,
        Err(SdJwtVcError::InvalidClaim { .. })
    ));
}

// ---------------------------------------------------------------------------------------------
// VCDM 2.0 credentials secured with SD-JWT
// ---------------------------------------------------------------------------------------------

fn credential_v2() -> CredentialV2 {
    CredentialV2::new(
        ISSUER.parse::<Did>().unwrap(),
        Subject::new(&holder().did).with_property("degree", json!({"name": "Bachelor of Science"})),
    )
    .with_valid_from("2010-01-01T19:23:24Z".parse::<Timestamp>().unwrap())
    .with_valid_until("2030-01-01T19:23:24Z".parse::<Timestamp>().unwrap())
}

fn builder_v2() -> SdJwtCredentialV2Builder {
    SdJwtCredentialV2Builder::new(credential_v2())
        .with_holder_key(&holder().signer.public_jwk())
        .conceal(["credentialSubject", "degree"])
}

#[tokio::test]
async fn a_vcdm_credential_signed_in_two_algorithms_validates_by_what_the_verifier_accepts() {
    let keys = keys().await;
    let (validator, asked) = validator(&keys);
    let sd_jwt = builder_v2()
        .sign_json(&[&keys.es256, &keys.ml_dsa])
        .await
        .unwrap();
    for signature in sd_jwt.signatures() {
        assert_eq!(signature.protected_header()["typ"], "vc+sd-jwt");
    }
    let presented = sd_jwt
        .disclose(&[claim_path!["credentialSubject", "degree"]])
        .unwrap()
        .sign_key_binding(&KeyBinding::new(AUDIENCE, NONCE, now()), &holder().signer)
        .await
        .unwrap();

    for (options, expected, lookups) in [
        (options(), [Verified, Verified], 2),
        (accepting([ES256, MlDsa65]), [Verified, Verified], 2),
        (accepting([ES256]), [Verified, Ignored], 1),
        (accepting([MlDsa65]), [Ignored, Verified], 1),
    ] {
        let validated = validator
            .validate_json_v2(&presented, &with_key_binding(options))
            .await
            .unwrap();

        let fared = fared(&validated.signatures);
        assert_eq!(
            fared.iter().map(|(_, fared)| *fared).collect::<Vec<_>>(),
            expected
        );
        assert_eq!(asked.take().len(), lookups);
        let first = if expected[0] == Verified {
            &keys.es256
        } else {
            &keys.ml_dsa
        };
        assert_eq!(validated.issuer_key, did_url(first.kid().unwrap()));
        assert_eq!(validated.credential.header().alg, first.alg());
        assert_eq!(
            validated.credential.credential().issuer.id().as_str(),
            ISSUER
        );
        assert_eq!(
            validated.credential.payload()["credentialSubject"]["degree"]["name"],
            "Bachelor of Science"
        );
        assert_eq!(validated.key_binding.unwrap().additional["nonce"], NONCE);
    }

    // Neither algorithm accepted, and each signature tampered in turn.
    let results = signatures(
        validator
            .validate_json_v2(&presented, &accepting([EdDSA]))
            .await
            .unwrap_err(),
    );
    assert_eq!(
        fared(&results),
        [("ES256", Ignored), ("ML-DSA-65", Ignored)]
    );
    for index in [0, 1] {
        let results = signatures(
            validator
                .validate_json_v2(&tampered(&sd_jwt, index), &options())
                .await
                .unwrap_err(),
        );
        assert!(is_invalid_signature(failure(&results, index)));
        assert_eq!(fared(&results)[1 - index].1, [NotExamined, Verified][index]);
    }

    // A signature of another issuer, and the credential's own checks.
    let foreign = builder_v2()
        .sign_json(&[&keys.es256, &keys.stranger])
        .await
        .unwrap();
    let results = signatures(
        validator
            .validate_json_v2(&foreign, &options())
            .await
            .unwrap_err(),
    );
    assert!(matches!(
        failure(&results, 1),
        SdJwtValidationError::Validation(ValidationError::IssuerMismatch { .. })
    ));
    let later = SdJwtValidationOptions::new()
        .with_time(TimeOptions::at("2031-01-01T00:00:00Z".parse().unwrap()));
    assert!(matches!(
        validator
            .validate_json_v2(&sd_jwt, &later)
            .await
            .unwrap_err(),
        SdJwtValidationError::Validation(ValidationError::Expired { .. })
    ));
    assert!(matches!(
        validator
            .validate_json_v2(&sd_jwt, &with_key_binding(options()))
            .await
            .unwrap_err(),
        SdJwtValidationError::KeyBindingRequired
    ));

    // An SD-JWT VC is not a VCDM 2.0 credential, under either signature.
    let results = signatures(
        validator
            .validate_json_v2(&issue(&keys).await, &options())
            .await
            .unwrap_err(),
    );
    for index in [0, 1] {
        assert!(matches!(
            failure(&results, index),
            SdJwtValidationError::CredentialV2(SdJwtCredentialV2Error::UnexpectedTyp(typ)) if typ == TYP
        ));
    }
    // Nor the other way around.
    let results = signatures(
        validator
            .validate_json(&sd_jwt, &options())
            .await
            .unwrap_err(),
    );
    for index in [0, 1] {
        assert!(matches!(
            failure(&results, index),
            SdJwtValidationError::Credential(SdJwtVcError::VcdmPayload)
        ));
    }

    let error = builder_v2()
        .with_kid("did:web:issuer.example#es256")
        .sign_json(&[&keys.es256, &keys.ml_dsa])
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        SdJwtCredentialV2Error::SdJwt(SdJwtError::Format(reason)) if reason.contains("2 signers")
    ));
}

#[tokio::test]
async fn a_credential_without_an_issuer_needs_a_certificate_chain_under_each_signature() {
    let keys = keys().await;
    let (validator, asked) = validator(&keys);
    let sd_jwt = SdJwtVcBuilder::new(VCT)
        .sign_json(&[&keys.es256, &keys.ml_dsa])
        .await
        .unwrap();

    let results = signatures(
        validator
            .validate_json(&sd_jwt, &options())
            .await
            .unwrap_err(),
    );

    for index in [0, 1] {
        assert!(matches!(
            failure(&results, index),
            SdJwtValidationError::Validation(ValidationError::Credential(
                CredentialError::MissingClaim("iss")
            ))
        ));
    }
    assert_eq!(asked.take().len(), 0);
}

// ---------------------------------------------------------------------------------------------
// Required algorithms
// ---------------------------------------------------------------------------------------------

fn is_missing(error: &SdJwtValidationError, expected: JwsAlgorithm) -> bool {
    matches!(
        error,
        SdJwtValidationError::MissingSignature { algorithm } if *algorithm == expected
    )
}

#[tokio::test]
async fn the_accepted_algorithms_do_not_say_that_a_signature_is_there_and_the_required_ones_do() {
    let keys = keys().await;
    let (validator, asked) = validator(&keys);
    let sd_jwt = issue(&keys).await;
    let both = accepting([ES256, MlDsa65]);
    let required = both.clone().with_required_algorithms([ES256, MlDsa65]);

    // As issued, a signature in each required algorithm is there and holds. The algorithms
    // are given as an array, a slice, a `Vec` or an iterator of references.
    let ml_dsa_slice: &[JwsAlgorithm] = &[MlDsa65];
    for options in [
        required.clone(),
        options().with_required_algorithms([ES256, MlDsa65]),
        options().with_required_algorithms(ml_dsa_slice),
        both.clone().with_required_algorithms(vec![ES256]),
        accepting([MlDsa65]).with_required_algorithms(ml_dsa_slice.iter()),
    ] {
        let validated = validator.validate_json(&sd_jwt, &options).await.unwrap();
        for result in &validated.signatures {
            let alg: JwsAlgorithm = result.algorithm.parse().unwrap();
            if options.required_algorithms.contains(&alg) {
                assert!(matches!(result.outcome, SignatureOutcome::Verified(_)));
            }
        }
    }
    asked.take();

    // What is left of the credential when its ML-DSA signature is removed, when the header of
    // that signature is rewritten to an algorithm this build does not know or to one the
    // verifier does not list, and the ES256 signature alone as a flattened JWS.
    let stripped = {
        let mut sd_jwt = sd_jwt.clone();
        sd_jwt.remove_signature(1).unwrap();
        sd_jwt
    };
    let relabelled = |alg: &str| {
        let header = json!({"alg": alg, "typ": TYP, "kid": keys.ml_dsa.kid().unwrap()});
        changed(&sd_jwt, "/signatures/1/protected", |protected| {
            *protected = json!(encode(header.to_string().as_bytes()));
        })
    };
    let variants = [
        stripped.clone(),
        relabelled("SLH-DSA-SHA2-128s"),
        relabelled("EdDSA"),
        stripped.clone().into_flattened().unwrap(),
    ];
    for (index, variant) in variants.iter().enumerate() {
        // The accepted algorithms say which signatures count, not that one is there: each of
        // these validates, by its ES256 signature.
        let validated = validator.validate_json(variant, &both).await.unwrap();
        assert!(matches!(
            validated.signatures[0].outcome,
            SignatureOutcome::Verified(_)
        ));
        assert!(
            validated.signatures[1..]
                .iter()
                .all(|result| matches!(result.outcome, SignatureOutcome::Ignored)),
            "{index}"
        );
        assert_eq!(asked.take().len(), 1);

        // With ML-DSA-65 required, none of them does, and no key is looked for.
        for options in [
            required.clone(),
            options().with_required_algorithms([ES256, MlDsa65]),
            options().with_required_algorithms([MlDsa65]),
        ] {
            let error = validator
                .validate_json(variant, &options)
                .await
                .unwrap_err();
            assert!(is_missing(&error, MlDsa65), "{index}: {error:?}");
            assert_eq!(
                error.to_string(),
                "no signature in the required algorithm `ML-DSA-65`"
            );
            assert_eq!(asked.take().len(), 0);
        }
    }

    // A counting signature in a required algorithm must validate.
    let results = signatures(
        validator
            .validate_json(&tampered(&sd_jwt, 1), &required)
            .await
            .unwrap_err(),
    );
    assert_eq!(
        fared(&results),
        [("ES256", Verified), ("ML-DSA-65", Failed)]
    );

    // The same for the first signature.
    let ml_dsa_alone = {
        let mut sd_jwt = sd_jwt.clone();
        sd_jwt.remove_signature(0).unwrap();
        sd_jwt
    };
    validator.validate_json(&ml_dsa_alone, &both).await.unwrap();
    let error = validator
        .validate_json(&ml_dsa_alone, &required)
        .await
        .unwrap_err();
    assert!(is_missing(&error, ES256), "{error:?}");
    asked.take();

    // An algorithm the accepted list does not have is never there: requiring it refuses
    // every SD-JWT, this one with both signatures included.
    for options in [
        accepting([ES256]).with_required_algorithms([MlDsa65]),
        accepting([ES256]).with_required_algorithms([ES256, MlDsa65]),
        accepting([]).with_required_algorithms([MlDsa65]),
    ] {
        let error = validator
            .validate_json(&sd_jwt, &options)
            .await
            .unwrap_err();
        assert!(is_missing(&error, MlDsa65), "{error:?}");
        assert_eq!(asked.take().len(), 0);
    }

    // The algorithms replace the ones set before.
    assert_eq!(
        required
            .clone()
            .with_required_algorithms([EdDSA])
            .required_algorithms,
        BTreeSet::from([EdDSA])
    );
    assert!(
        required
            .with_required_algorithms([] as [JwsAlgorithm; 0])
            .required_algorithms
            .is_empty()
    );
    assert!(options().required_algorithms.is_empty());
}

#[tokio::test]
async fn a_compact_sd_jwt_is_held_to_the_required_algorithms() {
    let keys = keys().await;
    let (validator, asked) = validator(&keys);
    let sd_jwt = issue(&keys).await;
    let es256 = sd_jwt.to_compact(0).unwrap();
    let ml_dsa = sd_jwt.to_compact(1).unwrap();

    let validated = validator
        .validate(&es256, &options().with_required_algorithms([ES256]))
        .await
        .unwrap();
    assert_eq!(fared(&validated.signatures), [("ES256", Verified)]);
    asked.take();

    // It has one signature: any other required algorithm is missing.
    for required in [vec![MlDsa65], vec![ES256, MlDsa65]] {
        let options = options().with_required_algorithms(&required);
        let error = validator.validate(&es256, &options).await.unwrap_err();
        assert!(is_missing(&error, MlDsa65), "{error:?}");
        let parsed = SdJwtVc::from_sd_jwt(es256.clone()).unwrap();
        let error = validator
            .validate_credential(parsed, &options)
            .await
            .unwrap_err();
        assert!(is_missing(&error, MlDsa65), "{error:?}");
        assert_eq!(asked.take().len(), 0);
    }
    let error = validator
        .validate(
            &ml_dsa,
            &options().with_required_algorithms([ES256, MlDsa65]),
        )
        .await
        .unwrap_err();
    assert!(is_missing(&error, ES256), "{error:?}");
    // The accepted algorithms are held first.
    let error = validator
        .validate(
            &es256,
            &accepting([MlDsa65]).with_required_algorithms([MlDsa65]),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        SdJwtValidationError::Validation(ValidationError::DisallowedAlgorithm(ES256))
    ));

    // A VCDM 2.0 credential alike, compact and JSON.
    let v2 = builder_v2().sign(&keys.es256).await.unwrap();
    let validated = validator
        .validate_v2(v2.sd_jwt(), &options().with_required_algorithms([ES256]))
        .await
        .unwrap();
    // The compact serialization reports its one signature.
    assert_eq!(fared(&validated.signatures), [("ES256", Verified)]);
    assert_eq!(validated.signatures[0].kid.as_deref(), keys.es256.kid());
    assert!(matches!(
        &validated.signatures[0].outcome,
        SignatureOutcome::Verified(key) if *key == validated.issuer_key
    ));
    asked.take();
    let options_ml_dsa = options().with_required_algorithms([MlDsa65]);
    let error = validator
        .validate_v2(v2.sd_jwt(), &options_ml_dsa)
        .await
        .unwrap_err();
    assert!(is_missing(&error, MlDsa65), "{error:?}");
    let error = validator
        .validate_credential_v2(v2.clone(), &options_ml_dsa)
        .await
        .unwrap_err();
    assert!(is_missing(&error, MlDsa65), "{error:?}");
    assert_eq!(asked.take().len(), 0);

    let mut json_v2 = builder_v2()
        .sign_json(&[&keys.es256, &keys.ml_dsa])
        .await
        .unwrap();
    let both = options().with_required_algorithms([ES256, MlDsa65]);
    validator.validate_json_v2(&json_v2, &both).await.unwrap();
    json_v2.remove_signature(1).unwrap();
    validator
        .validate_json_v2(&json_v2, &options())
        .await
        .unwrap();
    let error = validator
        .validate_json_v2(&json_v2, &both)
        .await
        .unwrap_err();
    assert!(is_missing(&error, MlDsa65), "{error:?}");
}

// ---------------------------------------------------------------------------------------------
// One key, one signature
// ---------------------------------------------------------------------------------------------

/// `sd_jwt` with `copies` more of its entry at `index`, appended.
fn with_copies(sd_jwt: &SdJwtJson, index: usize, copies: usize) -> SdJwtJson {
    changed(sd_jwt, "/signatures", |signatures| {
        let mut entry = signatures[index].clone();
        entry.as_object_mut().unwrap().remove("header");
        signatures
            .as_array_mut()
            .unwrap()
            .extend(std::iter::repeat_n(entry, copies));
    })
}

fn is_repeated(error: &SdJwtValidationError, expected: (usize, usize)) -> bool {
    matches!(
        error,
        SdJwtValidationError::RepeatedKey { first, second } if (*first, *second) == expected
    )
}

#[tokio::test]
async fn one_key_does_not_count_twice() {
    let keys = keys().await;
    let (validator, asked) = validator(&keys);
    let sd_jwt = issue(&keys).await;

    // An entry given twice is one signature, whichever entry it is: no key is looked for.
    for (index, expected) in [(0, (0, 2)), (1, (1, 2))] {
        let twice = with_copies(&sd_jwt, index, 1);
        for options in [
            options(),
            accepting([ES256, MlDsa65]),
            options().with_required_algorithms([ES256, MlDsa65]),
        ] {
            let error = validator.validate_json(&twice, &options).await.unwrap_err();
            assert!(is_repeated(&error, expected), "{error:?}");
            assert_eq!(asked.take().len(), 0);
        }
    }
    // Entries that do not count are not compared.
    let validated = validator
        .validate_json(&with_copies(&sd_jwt, 1, 1), &accepting([ES256]))
        .await
        .unwrap();
    assert_eq!(
        fared(&validated.signatures),
        [
            ("ES256", Verified),
            ("ML-DSA-65", Ignored),
            ("ML-DSA-65", Ignored)
        ]
    );
    asked.take();

    // One signature, eight times.
    let single = builder().sign_json(&[&keys.es256]).await.unwrap();
    let eight = with_copies(&single, 0, 7);
    assert_eq!(eight.signatures().len(), 8);
    for options in [
        options(),
        accepting([ES256]),
        options().with_required_algorithms([ES256]),
    ] {
        let error = validator.validate_json(&eight, &options).await.unwrap_err();
        assert!(is_repeated(&error, (0, 1)), "{error:?}");
        assert_eq!(
            error.to_string(),
            "signatures 0 and 1 are made with the same key"
        );
        assert_eq!(asked.take().len(), 0);
    }

    // One key under two names: the headers differ, and the keys they resolve to are one.
    let alias = keys.es256.clone().with_kid(format!("{ISSUER}#es256-alias"));
    let (resolver, asked) = RecordingRoles::new(DocumentKeyResolver::new(document(
        ISSUER,
        &[&keys.es256, &keys.ml_dsa, &alias],
    )));
    let validator = SdJwtCredentialValidator::new(resolver, DefaultVerifier);
    let sd_jwt = builder()
        .sign_json(&[&keys.es256, &keys.ml_dsa, &alias])
        .await
        .unwrap();
    for options in [options(), accepting([ES256])] {
        let error = validator
            .validate_json(&sd_jwt, &options)
            .await
            .unwrap_err();
        assert!(is_repeated(&error, (0, 2)), "{error:?}");
    }
    asked.take();
    validator
        .validate_json(&sd_jwt, &accepting([MlDsa65]))
        .await
        .unwrap();
    assert_eq!(asked.take().len(), 1);
}

/// A `kid` names one key, whatever else a header carries next to it: a key reference tries
/// the `kid` first. `sign_json` does not write two headers with one `kid`, and a validator
/// refuses them before any key is looked for.
/// An entry given twice is one key also when its header fails what a signature is held to,
/// and is refused as such before any key is looked for.
#[tokio::test]
async fn an_entry_given_twice_is_one_key_also_when_its_header_fails() {
    let keys = keys().await;
    let (validator, asked) = validator(&keys);
    let untyped = json!({"alg": "ES256", "typ": "JWT", "kid": keys.second_es256.kid().unwrap()});
    let failing = cosigned(&issue(&keys).await, &untyped, &keys.second_es256).await;

    // Once, the entry fails as a signature.
    let error = validator
        .validate_json(&failing, &options())
        .await
        .unwrap_err();
    let results = signatures(error);
    assert!(
        matches!(
            failure(&results, 2),
            SdJwtValidationError::Credential(SdJwtVcError::UnexpectedTyp(_))
        ),
        "{results:?}"
    );
    asked.take();

    let twice = with_copies(&failing, 2, 1);
    let error = validator
        .validate_json(&twice, &options())
        .await
        .unwrap_err();
    assert!(is_repeated(&error, (2, 3)), "{error:?}");
    assert_eq!(asked.take().len(), 0);
}

#[tokio::test]
async fn headers_with_one_kid_name_one_key() {
    let keys = keys().await;
    let (validator, asked) = validator(&keys);
    let counting = Counting(keys.es256.clone(), AtomicUsize::new(0));
    let kid = keys.es256.kid().unwrap();
    let named = json!({"alg": "ES256", "typ": TYP, "kid": kid});
    let payload = json!({"iss": ISSUER, "vct": VCT, "iat": issued_at().unix_seconds()});
    let single = builder().sign_json(&[&keys.es256]).await.unwrap();

    for (parameter, value) in [
        ("jku", json!("https://issuer.example/jwks.json")),
        (
            "jwk",
            serde_json::to_value(keys.es256.public_jwk()).unwrap(),
        ),
    ] {
        let mut extended = named.clone();
        extended[parameter] = value;
        let headers: [JwsHeader; 2] = [
            serde_json::from_value(named.clone()).unwrap(),
            serde_json::from_value(extended.clone()).unwrap(),
        ];
        for [first, second] in [[0, 1], [1, 0]] {
            let error = SdJwtBuilder::new(payload.as_object().unwrap().clone())
                .sign_json(&[
                    (&headers[first], &counting as &dyn Signer),
                    (&headers[second], &counting),
                ])
                .await
                .unwrap_err();
            assert!(
                matches!(
                    &error,
                    SdJwtError::Format(reason)
                        if reason == "the headers of signatures 0 and 1 name the same key"
                ),
                "{parameter}: {error:?}"
            );
            assert_eq!(counting.1.load(Ordering::Relaxed), 0);
        }

        let error = validator
            .validate_json(&cosigned(&single, &extended, &keys.es256).await, &options())
            .await
            .unwrap_err();
        assert!(is_repeated(&error, (0, 1)), "{parameter}: {error:?}");
        assert_eq!(asked.take().len(), 0, "{parameter}");
    }
}

/// One signature is accepted and refused as its compact SD-JWT is. What fails for the
/// signature is reported per signature, with the error of the compact SD-JWT as its source.
#[tokio::test]
async fn one_signature_fails_as_its_compact_sd_jwt_does_and_is_reported_per_signature() {
    let keys = keys().await;
    let (validator, _) = validator(&keys);
    let payload = json!({"iss": ISSUER, "vct": VCT, "iat": issued_at().unix_seconds()});
    let mut header = JwsHeader::new(ES256).with_typ("example+sd-jwt");
    header.kid = keys.es256.kid().map(str::to_owned);
    let wrong_typ = SdJwtBuilder::new(payload.as_object().unwrap().clone())
        .sign_json(&[(&header, &keys.es256 as &dyn Signer)])
        .await
        .unwrap();
    let single = builder().sign_json(&[&keys.es256]).await.unwrap();

    for sd_jwt in [tampered(&single, 0), wrong_typ] {
        let flattened = sd_jwt.into_flattened().unwrap();
        let compact = validator
            .validate(&flattened.to_compact(0).unwrap(), &options())
            .await
            .unwrap_err();
        let error = validator
            .validate_json(&flattened, &options())
            .await
            .unwrap_err();
        let SdJwtValidationError::Signatures { results, source } = &error else {
            panic!("{error:?}");
        };
        assert!(!matches!(compact, SdJwtValidationError::Signatures { .. }));
        assert!(matches!(
            &results[..],
            [SignatureResult {
                outcome: SignatureOutcome::Failed(_),
                ..
            }]
        ));
        assert_eq!(source.as_ref().unwrap().to_string(), compact.to_string());
    }
}

/// What no signature covers reaches an error message quoted, escaped and cut: an unprotected
/// `kid`, and the header of an entry anyone can add.
#[tokio::test]
async fn unsigned_text_is_quoted_and_cut_in_errors() {
    let keys = keys().await;
    let (validator, _) = validator(&keys);
    let text = format!("evil\nline {}", "A".repeat(300));
    let shown = format!("{:?}…", &text[..64]);

    // An unprotected `kid`.
    let payload = json!({"iss": ISSUER, "vct": VCT, "iat": issued_at().unix_seconds()});
    let unnamed = JwsHeader::new(ES256).with_typ(TYP);
    let sd_jwt = SdJwtBuilder::new(payload.as_object().unwrap().clone())
        .sign_json(&[(&unnamed, &keys.es256 as &dyn Signer)])
        .await
        .unwrap();
    let kid = changed(&sd_jwt, "/signatures/0/header", |header| {
        header["kid"] = json!(text);
    });
    let message = validator
        .validate_json(&kid, &options())
        .await
        .unwrap_err()
        .to_string();
    assert!(message.contains(&shown), "{message}");
    assert!(!message.contains('\n') && message.len() < 300, "{message}");

    // The `typ` of an added entry, of either credential type.
    let typ = |expected: &str| {
        format!(
            "signature 2 in \"ES256\" did not validate: header `typ` is {shown}, not `{expected}`"
        )
    };
    let header = json!({"alg": "ES256", "typ": text, "kid": keys.second_es256.kid().unwrap()});
    let added = cosigned(&issue(&keys).await, &header, &keys.second_es256).await;
    let error = validator
        .validate_json(&added, &options())
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), typ(TYP));
    let v2 = builder_v2()
        .sign_json(&[&keys.es256, &keys.ml_dsa])
        .await
        .unwrap();
    let added = cosigned(&v2, &header, &keys.second_es256).await;
    let error = validator
        .validate_json_v2(&added, &options())
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), typ("vc+sd-jwt"));
}

/// A signer that counts how often it is asked to sign.
struct Counting<S>(S, AtomicUsize);

#[async_trait::async_trait]
impl<S: Signer> Signer for Counting<S> {
    fn alg(&self) -> JwsAlgorithm {
        self.0.alg()
    }

    fn kid(&self) -> Option<&str> {
        self.0.kid()
    }

    async fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignError> {
        self.1.fetch_add(1, Ordering::Relaxed);
        self.0.sign(signing_input).await
    }
}

#[tokio::test]
async fn sign_json_does_not_write_what_validation_refuses() {
    let keys = keys().await;
    let counting = Counting(keys.es256.clone(), AtomicUsize::new(0));
    let signed = || counting.1.swap(0, Ordering::Relaxed);
    let unnamed = common::Es256Signer::rfc7515_a3();
    assert_eq!(unnamed.kid(), None);
    let refused = |error: &SdJwtError, expected: &str| {
        assert!(
            matches!(error, SdJwtError::Format(reason) if reason.contains(expected)),
            "{expected}: {error:?}"
        );
    };

    // One key under two signatures, and a signer that names no key: nothing is signed.
    for (signers, expected) in [
        (
            vec![&counting as &dyn Signer, &keys.es256],
            "the headers of signatures 0 and 1 name the same key",
        ),
        (
            vec![&counting as &dyn Signer, &unnamed],
            "signer 1 names no key",
        ),
        (vec![&unnamed as &dyn Signer], "signer 0 names no key"),
    ] {
        match builder().sign_json(&signers).await {
            Err(SdJwtVcError::SdJwt(error)) => refused(&error, expected),
            other => panic!("{expected}: {other:?}"),
        }
        match builder_v2().sign_json(&signers).await {
            Err(SdJwtCredentialV2Error::SdJwt(error)) => refused(&error, expected),
            other => panic!("{expected}: {other:?}"),
        }
        assert_eq!(signed(), 0);
    }
    // More signers than a JWS carries, refused before their headers are compared.
    let nine = vec![&counting as &dyn Signer; 9];
    let too_many = |error: &SdJwtError| {
        assert!(
            matches!(
                error,
                SdJwtError::Jws(JwsError::TooManySignatures { count: 9, max: 8 })
            ),
            "{error:?}"
        );
    };
    match builder().sign_json(&nine).await {
        Err(SdJwtVcError::SdJwt(error)) => too_many(&error),
        other => panic!("{other:?}"),
    }
    match builder_v2().sign_json(&nine).await {
        Err(SdJwtCredentialV2Error::SdJwt(error)) => too_many(&error),
        other => panic!("{other:?}"),
    }
    assert_eq!(signed(), 0);
    // A `kid` given to the builder names the key of a single signer that has none.
    let (validator, _) = validator(&keys);
    let named = builder()
        .with_kid(keys.second_es256.kid().unwrap())
        .sign_json(&[&keys.second_es256.clone().with_kid("unused")])
        .await
        .unwrap();
    validator.validate_json(&named, &options()).await.unwrap();

    // The credential is read back as a validator reads it, so that claims it would refuse
    // are refused here.
    let error = builder()
        .with_claim("status", json!(5))
        .sign_json(&[&counting, &keys.ml_dsa])
        .await
        .unwrap_err();
    assert!(matches!(error, SdJwtVcError::Claims(_)), "{error:?}");
    let credential = credential_v2().with_property("iss", json!(OTHER_ISSUER));
    let error = SdJwtCredentialV2Builder::new(credential)
        .sign_json(&[&counting, &keys.ml_dsa])
        .await
        .unwrap_err();
    assert!(
        matches!(
            &error,
            SdJwtCredentialV2Error::Credential(CredentialError::ClaimMismatch { claim, .. })
                if *claim == "iss"
        ),
        "{error:?}"
    );
    assert_eq!(signed(), 2);
}

// ---------------------------------------------------------------------------------------------
// The first signature
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn an_ignored_first_signature_still_carries_the_disclosures_and_the_key_binding() {
    let keys = keys().await;
    let (validator, _) = validator(&keys);
    let sd_jwt = issue(&keys).await;
    let ml_dsa_only = || with_key_binding(accepting([MlDsa65]));

    // A verifier of ML-DSA-65 ignores the first signature, in ES256. The disclosures and the
    // key binding JWT are still read from its unprotected header, and the `sd_hash` is still
    // over it.
    let presented = present(&sd_jwt).await;
    let validated = validator
        .validate_json(&presented, &ml_dsa_only())
        .await
        .unwrap();
    assert_eq!(
        fared(&validated.signatures),
        [("ES256", Ignored), ("ML-DSA-65", Verified)]
    );
    assert_eq!(validated.credential.payload()["given_name"], "John");
    assert_eq!(
        validated.key_binding.unwrap().additional["sd_hash"],
        presented.sd_hash(HashAlgorithm::Sha256)
    );

    // That entry is one nobody verified. A holder that presents another one in its place,
    // here a signature that does not hold, and binds to it, is accepted alike: the key
    // binding says what the holder presented, and the credential is the one the ML-DSA
    // signature secures.
    let presented = present(&tampered(&sd_jwt, 0)).await;
    let validated = validator
        .validate_json(&presented, &ml_dsa_only())
        .await
        .unwrap();
    assert_eq!(
        fared(&validated.signatures),
        [("ES256", Ignored), ("ML-DSA-65", Verified)]
    );
    assert_eq!(validated.issuer_key, did_url(keys.ml_dsa.kid().unwrap()));
    assert_eq!(
        validated.credential.sd_jwt().jwt().as_str(),
        presented.signatures()[1].decode().unwrap().as_str()
    );
    assert!(validated.key_binding.is_some());
    // A verifier for which the first signature counts refuses it.
    let results = signatures(
        validator
            .validate_json(&presented, &with_key_binding(options()))
            .await
            .unwrap_err(),
    );
    assert_eq!(
        fared(&results),
        [("ES256", Failed), ("ML-DSA-65", NotExamined)]
    );
}

#[tokio::test]
async fn the_key_binding_binds_the_first_position_and_no_other() {
    let keys = keys().await;
    let (validator, _) = validator(&keys);
    let sd_jwt = builder()
        .sign_json(&[&keys.es256, &keys.ml_dsa, &keys.second_es256])
        .await
        .unwrap();
    let presented = present(&sd_jwt).await;
    let sd_hash = presented.sd_hash(HashAlgorithm::Sha256);
    validator
        .validate_json(&presented, &with_key_binding(options()))
        .await
        .unwrap();

    // The second and the third signature exchanged: the key binding holds as before.
    let exchanged = changed(&presented, "/signatures", |signatures| {
        signatures.as_array_mut().unwrap().swap(1, 2);
    });
    assert_eq!(exchanged.sd_hash(HashAlgorithm::Sha256), sd_hash);
    let validated = validator
        .validate_json(&exchanged, &with_key_binding(options()))
        .await
        .unwrap();
    assert_eq!(
        fared(&validated.signatures),
        [
            ("ES256", Verified),
            ("ES256", Verified),
            ("ML-DSA-65", Verified)
        ]
    );
    // Either of them removed: the same.
    for index in [1, 2] {
        let mut fewer = presented.clone();
        fewer.remove_signature(index).unwrap();
        assert_eq!(fewer.signatures().len(), 2);
        assert_eq!(fewer.key_binding_jwt(), presented.key_binding_jwt());
        assert_eq!(fewer.sd_hash(HashAlgorithm::Sha256), sd_hash);
        validator
            .validate_json(&fewer, &with_key_binding(options()))
            .await
            .unwrap();
    }

    // Another signature in the first place: every signature still holds, and the key
    // binding no longer does.
    for index in [1, 2] {
        let moved = changed(&presented, "/signatures", |signatures| {
            let header = signatures[0].as_object_mut().unwrap().remove("header");
            signatures.as_array_mut().unwrap().swap(0, index);
            signatures[0]["header"] = header.unwrap();
        });
        assert_eq!(moved.key_binding_jwt(), presented.key_binding_jwt());
        let validated = validator.validate_json(&moved, &options()).await.unwrap();
        assert!(
            validated
                .signatures
                .iter()
                .all(|result| matches!(result.outcome, SignatureOutcome::Verified(_)))
        );
        let error = validator
            .validate_json(&moved, &with_key_binding(options()))
            .await
            .unwrap_err();
        assert!(
            matches!(error, SdJwtValidationError::SdHashMismatch { .. }),
            "{error:?}"
        );
    }

    // The first signature cannot be removed from under a key binding JWT.
    let mut bound = presented.clone();
    assert!(matches!(
        bound.remove_signature(0),
        Err(SdJwtError::Format(reason)) if reason.contains("key binding JWT covers the first signature")
    ));
    assert_eq!(bound, presented);
    let mut unbound = presented.clone().without_key_binding();
    unbound.remove_signature(0).unwrap();
    assert_eq!(unbound.disclosures(), presented.disclosures());
    let validated = validator.validate_json(&unbound, &options()).await.unwrap();
    assert_eq!(
        fared(&validated.signatures),
        [("ML-DSA-65", Verified), ("ES256", Verified)]
    );
    assert_eq!(validated.credential.payload()["given_name"], "John");
}

// ---------------------------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn text_of_the_token_in_a_message_is_quoted_and_cut() {
    let keys = keys().await;
    let (validator, _) = validator(&keys);
    let sd_jwt = issue(&keys).await;
    let with_alg = |alg: &str| {
        let header = json!({"alg": alg, "typ": TYP});
        changed(&sd_jwt, "/signatures/1/protected", |protected| {
            *protected = json!(encode(header.to_string().as_bytes()));
        })
    };

    // An `alg` with a line break in it, made to read as a line of its own in a log.
    let forged = "ES256\nsignature 1 in ML-DSA-65 verified";
    let error = validator
        .validate_json(&with_alg(forged), &options())
        .await
        .unwrap_err();
    let message = error.to_string();
    assert_eq!(
        message,
        r#"signature 1 in "ES256\nsignature 1 in ML-DSA-65 verified" did not validate: invalid JWS: unsupported JWS algorithm "ES256\nsignature 1 in ML-DSA-65 verified""#
    );
    assert!(!message.contains('\n'));
    // The result has the algorithm as it is written.
    assert_eq!(signatures(error)[1].algorithm, forged);

    // A long one is cut.
    let long = "A".repeat(10_000);
    let error = validator
        .validate_json(&with_alg(&long), &options())
        .await
        .unwrap_err();
    let message = error.to_string();
    assert!(message.len() < 250, "{}", message.len());
    assert!(message.contains(&format!("\"{}\"…", "A".repeat(64))));

    // The name of an unprotected header parameter alike.
    let mut jws = sd_jwt.jws().clone();
    jws.set_unprotected(1, "x\ny", json!(1)).unwrap();
    let error = validator
        .validate_json(&SdJwtJson::from_jws(jws).unwrap(), &options())
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        r#"signature 1 in "ML-DSA-65" did not validate: unprotected header parameter "x\ny" is not accepted"#
    );
}

// ---------------------------------------------------------------------------------------------
// Key binding and status, as for a compact SD-JWT
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_key_binding_policy_and_age_hold_in_the_json_serialization() {
    let keys = keys().await;
    let (validator, _) = validator(&keys);
    let sd_jwt = issue(&keys).await;
    let presented = present(&sd_jwt).await;
    let when_cnf = |options: SdJwtValidationOptions| {
        options.with_key_binding_policy(KeyBindingPolicy::WhenCnf)
    };

    // The credential has `cnf`: key binding is required of it.
    let validated = validator
        .validate_json(&presented, &when_cnf(with_key_binding(options())))
        .await
        .unwrap();
    assert!(validated.key_binding.is_some() && validated.holder_key.is_some());
    assert!(matches!(
        validator
            .validate_json(&sd_jwt, &when_cnf(with_key_binding(options())))
            .await
            .unwrap_err(),
        SdJwtValidationError::KeyBindingRequired
    ));
    assert!(matches!(
        validator
            .validate_json(&presented, &when_cnf(options()))
            .await
            .unwrap_err(),
        SdJwtValidationError::KeyBindingOptionsMissing
    ));
    // One without `cnf` is validated without, though the options have what to check it with.
    let unbound = SdJwtVcBuilder::new(VCT)
        .with_issuer(ISSUER)
        .with_issued_at(issued_at())
        .with_expires_at(expires_at())
        .sign_json(&[&keys.es256, &keys.ml_dsa])
        .await
        .unwrap();
    let validated = validator
        .validate_json(&unbound, &when_cnf(with_key_binding(options())))
        .await
        .unwrap();
    assert!(validated.key_binding.is_none() && validated.holder_key.is_none());
    assert!(matches!(
        validator
            .validate_json(&unbound, &with_key_binding(options()))
            .await
            .unwrap_err(),
        SdJwtValidationError::KeyBindingRequired
    ));

    // The age of the key binding JWT, signed at `now()`.
    let aged = |seconds: u64| {
        options().with_key_binding(
            KeyBindingOptions::new(AUDIENCE, NONCE)
                .with_time(TimeOptions::at(now() + Duration::from_secs(seconds)))
                .with_max_age(Duration::from_secs(60)),
        )
    };
    validator
        .validate_json(&presented, &aged(60))
        .await
        .unwrap();
    assert!(matches!(
        validator
            .validate_json(&presented, &aged(61))
            .await
            .unwrap_err(),
        SdJwtValidationError::KeyBindingTooOld { max_age, .. } if max_age == Duration::from_secs(60)
    ));

    // A VCDM 2.0 credential alike.
    let v2 = builder_v2()
        .sign_json(&[&keys.es256, &keys.ml_dsa])
        .await
        .unwrap();
    let presented = present_v2(&v2).await;
    validator
        .validate_json_v2(&presented, &when_cnf(with_key_binding(options())))
        .await
        .unwrap();
    assert!(matches!(
        validator
            .validate_json_v2(&v2, &when_cnf(with_key_binding(options())))
            .await
            .unwrap_err(),
        SdJwtValidationError::KeyBindingRequired
    ));
    assert!(matches!(
        validator
            .validate_json_v2(&presented, &aged(61))
            .await
            .unwrap_err(),
        SdJwtValidationError::KeyBindingTooOld { .. }
    ));
}

/// The holder presents the `degree` of a VCDM 2.0 credential with key binding.
async fn present_v2(sd_jwt: &SdJwtJson) -> SdJwtJson {
    sd_jwt
        .disclose(&[claim_path!["credentialSubject", "degree"]])
        .unwrap()
        .sign_key_binding(&KeyBinding::new(AUDIENCE, NONCE, now()), &holder().signer)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_holder_binds_a_presentation_with_an_ml_dsa_key() {
    let keys = keys().await;
    let (validator, _) = validator(&keys);
    let store = Arc::new(InMemoryKeyStore::with_seed([11; 32]));
    let holder_key = signer(&store, KeyType::Akp, MlDsa65, "holder-key").await;
    let sd_jwt = builder()
        .with_holder_key(holder_key.public_jwk())
        .sign_json(&[&keys.es256, &keys.ml_dsa])
        .await
        .unwrap();
    let presented = sd_jwt
        .disclose(&[claim_path!["given_name"]])
        .unwrap()
        .sign_key_binding(&KeyBinding::new(AUDIENCE, NONCE, now()), &holder_key)
        .await
        .unwrap();
    let kb_jwt = presented.key_binding_jwt().unwrap().decode().unwrap();
    assert_eq!(kb_jwt.alg(), MlDsa65);
    assert_eq!(kb_jwt.signature().len(), 3309);

    let ml_dsa_holder = |options: SdJwtValidationOptions| {
        options.with_key_binding(
            KeyBindingOptions::new(AUDIENCE, NONCE)
                .with_time(TimeOptions::at(now()))
                .with_accepted_algorithms([MlDsa65]),
        )
    };
    for options in [
        with_key_binding(options()),
        ml_dsa_holder(options()),
        // The issuer's algorithms are apart from the holder's.
        ml_dsa_holder(accepting([ES256])),
    ] {
        let validated = validator.validate_json(&presented, &options).await.unwrap();
        let (reference, key) = validated.holder_key.unwrap();
        assert_eq!(key, *holder_key.public_jwk());
        assert!(matches!(reference, KeyReference::Jwk(_)));
        assert_eq!(validated.key_binding.unwrap().additional["nonce"], NONCE);
    }
    let es256_holder = options().with_key_binding(
        KeyBindingOptions::new(AUDIENCE, NONCE)
            .with_time(TimeOptions::at(now()))
            .with_accepted_algorithms([ES256]),
    );
    assert!(matches!(
        validator
            .validate_json(&presented, &es256_holder)
            .await
            .unwrap_err(),
        SdJwtValidationError::DisallowedKeyBindingAlgorithm(MlDsa65)
    ));

    // A key binding JWT whose signature does not hold.
    let forged = changed(&presented, "/signatures/0/header/kb_jwt", |kb_jwt| {
        let text = kb_jwt.as_str().unwrap();
        let (signed, signature) = text.rsplit_once('.').unwrap();
        let mut signature = decode(signature);
        signature[10] ^= 1;
        *kb_jwt = json!(format!("{signed}.{}", encode(&signature)));
    });
    let error = validator
        .validate_json(&forged, &with_key_binding(options()))
        .await
        .unwrap_err();
    assert!(is_invalid_signature(&error), "{error:?}");
    // Another holder's.
    let other = present(&sd_jwt).await;
    let error = validator
        .validate_json(&other, &with_key_binding(options()))
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            SdJwtValidationError::Validation(ValidationError::Signature(_))
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn the_sd_hash_is_in_the_hash_algorithm_of_the_sd_jwt() {
    let keys = keys().await;
    let (validator, _) = validator(&keys);

    for alg in [HashAlgorithm::Sha384, HashAlgorithm::Sha512] {
        let sd_jwt = builder()
            .with_hash_algorithm(alg)
            .sign_json(&[&keys.es256, &keys.ml_dsa])
            .await
            .unwrap();
        assert_eq!(sd_jwt.hash_algorithm().unwrap(), alg);
        let presented = present(&sd_jwt).await;

        let validated = validator
            .validate_json(&presented, &with_key_binding(options()))
            .await
            .unwrap();

        // The digest is the one of the compact SD-JWT of the first signature, in `_sd_alg`.
        let sd_hash = validated.key_binding.unwrap().additional["sd_hash"].clone();
        let compact = presented.to_compact(0).unwrap();
        assert_eq!(sd_hash, compact.sd_hash(alg));
        assert_eq!(sd_hash, presented.sd_hash(alg));
        assert_ne!(sd_hash, presented.sd_hash(HashAlgorithm::Sha256));
        validator
            .validate(&compact, &with_key_binding(options()))
            .await
            .unwrap();

        // A key binding JWT over the SHA-256 digest is not one of this SD-JWT.
        let header = JwsHeader::for_signer(&holder().signer).with_typ("kb+jwt");
        let claims: JwtClaims = serde_json::from_value(json!({
            "aud": AUDIENCE,
            "nonce": NONCE,
            "iat": now().unix_seconds(),
            "sd_hash": presented.sd_hash(HashAlgorithm::Sha256)
        }))
        .unwrap();
        let kb_jwt = Jwt::sign(&header, &claims, &holder().signer).await.unwrap();
        let other = presented.clone().with_key_binding(kb_jwt);
        let error = validator
            .validate_json(&other, &with_key_binding(options()))
            .await
            .unwrap_err();
        assert!(
            matches!(error, SdJwtValidationError::SdHashMismatch { .. }),
            "{error:?}"
        );
    }
}

/// A status check with one verdict for every status.
#[derive(Debug, Clone, Copy)]
struct Verdict(bool);

#[async_trait::async_trait]
impl StatusCheck for Verdict {
    async fn check(&self, _: CredentialStatus<'_>, _: TimeOptions) -> Result<(), StatusError> {
        if self.0 {
            Ok(())
        } else {
            Err(StatusError::Invalid("revoked".to_owned()))
        }
    }
}

#[tokio::test]
async fn the_status_is_checked_in_the_json_serialization() {
    let keys = keys().await;
    let status = || {
        Status::status_list(StatusListRef::new(
            "https://issuer.example/statuslists/1",
            7,
        ))
    };
    let vc = builder()
        .with_status(status())
        .sign_json(&[&keys.es256, &keys.ml_dsa])
        .await
        .unwrap();
    let v2 = builder_v2()
        .with_status(status())
        .sign_json(&[&keys.es256, &keys.ml_dsa])
        .await
        .unwrap();
    let is_revoked = |error: &SdJwtValidationError| {
        matches!(
            error,
            SdJwtValidationError::Validation(ValidationError::Status(StatusError::Invalid(status)))
                if status == "revoked"
        )
    };
    let is_unchecked = |error: &SdJwtValidationError| {
        matches!(
            error,
            SdJwtValidationError::Validation(ValidationError::StatusUnchecked(_))
        )
    };

    // Without a status check, a status cannot be checked.
    let (unchecking, _) = validator(&keys);
    let error = unchecking.validate_json(&vc, &options()).await.unwrap_err();
    assert!(is_unchecked(&error), "{error:?}");
    let error = unchecking
        .validate_json_v2(&v2, &options())
        .await
        .unwrap_err();
    assert!(is_unchecked(&error), "{error:?}");

    for options in [options(), accepting([ES256]), accepting([MlDsa65])] {
        let valid = validator(&keys).0.with_status_check(Verdict(true));
        valid.validate_json(&vc, &options).await.unwrap();
        valid.validate_json_v2(&v2, &options).await.unwrap();

        let revoked = validator(&keys).0.with_status_check(Verdict(false));
        let error = revoked.validate_json(&vc, &options).await.unwrap_err();
        assert!(is_revoked(&error), "{error:?}");
        let error = revoked.validate_json_v2(&v2, &options).await.unwrap_err();
        assert!(is_revoked(&error), "{error:?}");
        // The policy that skips every status skips these.
        let skipping = options.clone().with_status(StatusPolicy::SkipAll);
        revoked.validate_json(&vc, &skipping).await.unwrap();
        revoked.validate_json_v2(&v2, &skipping).await.unwrap();
    }
}

#[tokio::test]
async fn an_additional_typ_is_accepted_for_a_vcdm_credential_in_the_json_serialization() {
    let keys = keys().await;
    let (validator, _) = validator(&keys);
    let mut claims = credential_v2().to_jwt_claims();
    claims.iss = Some(ISSUER.to_owned());
    let claims = serde_json::to_value(&claims).unwrap();
    let headers = [
        JwsHeader::for_signer(&keys.es256).with_typ("example+sd-jwt"),
        JwsHeader::for_signer(&keys.ml_dsa).with_typ("example+sd-jwt"),
    ];
    let sd_jwt = SdJwtBuilder::new(claims.as_object().unwrap().clone())
        .sign_json(&[(&headers[0], &keys.es256), (&headers[1], &keys.ml_dsa)])
        .await
        .unwrap();

    let validated = validator
        .validate_json_v2(&sd_jwt, &options().with_additional_typ("example+sd-jwt"))
        .await
        .unwrap();
    assert_eq!(
        fared(&validated.signatures),
        [("ES256", Verified), ("ML-DSA-65", Verified)]
    );
    assert_eq!(
        validated.credential.header().typ.as_deref(),
        Some("example+sd-jwt")
    );

    for options in [options(), options().with_additional_typ("other+sd-jwt")] {
        let results = signatures(
            validator
                .validate_json_v2(&sd_jwt, &options)
                .await
                .unwrap_err(),
        );
        for index in [0, 1] {
            assert!(matches!(
                failure(&results, index),
                SdJwtValidationError::CredentialV2(SdJwtCredentialV2Error::UnexpectedTyp(typ))
                    if typ == "example+sd-jwt"
            ));
        }
    }
}

/// The validated types cross a `catch_unwind` boundary, with their results, as they did before
/// they carried results.
#[test]
fn validated_credentials_are_unwind_safe() {
    fn assert_unwind_safe<T: std::panic::UnwindSafe + std::panic::RefUnwindSafe>() {}
    assert_unwind_safe::<identity_kit::sd_jwt_vc::ValidatedSdJwtVc>();
    assert_unwind_safe::<identity_kit::sd_jwt_vc::ValidatedSdJwtCredentialV2>();
    assert_unwind_safe::<SignatureResult>();
}
