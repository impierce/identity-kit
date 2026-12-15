//! `SdJwtCredentialValidator` on SD-JWTs in the JWS JSON Serialization (RFC 9901 §8): an
//! issuer with an ES256 and an ML-DSA-65 key (RFC 9964) in one DID document signs one
//! credential with both, and a verifier validates the signatures in the algorithms it accepts.
//! Each signature that counts is held to what the signature of a compact SD-JWT is held to;
//! one that does not is ignored, its key never looked for (a resolver counts the lookups).
#![cfg(all(
    feature = "sd-jwt",
    feature = "in-memory",
    feature = "ml-dsa",
    feature = "did-jwk"
))]
#![expect(
    clippy::too_many_lines,
    reason = "a test walks one credential through every list of accepted algorithms"
)]

mod common;

use std::sync::Arc;

use identity_kit::claim_path;
use identity_kit::did::{Did, DidDocument};
use identity_kit::jose::{
    AcceptedAlgorithms, DefaultVerifier, JsonJws, JwsAlgorithm, JwsError, JwsHeader, KeyType,
    Signer, VerificationError,
};
use identity_kit::keys::{InMemoryKeyStore, KeySigner, KeySpec, KeyStore};
use identity_kit::resolver::{DocumentKeyResolver, KeyReference};
use identity_kit::sd_jwt_vc::validation::{KeyBindingOptions, SdJwtValidationOptions};
use identity_kit::sd_jwt_vc::{
    KeyBinding, LEGACY_TYP, SdJwtBuilder, SdJwtCredentialV2Builder, SdJwtCredentialV2Error,
    SdJwtCredentialValidator, SdJwtError, SdJwtJson, SdJwtValidationError, SdJwtVcBuilder,
    SdJwtVcError, SignatureOutcome, SignatureResult, TYP,
};
use identity_kit::vc::validation::{TimeOptions, ValidationError};
use identity_kit::vc::{CredentialError, CredentialV2, Subject, Timestamp};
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
                other => panic!("unexpected outcome {other:?}"),
            };
            (result.algorithm.as_str(), fared)
        })
        .collect()
}

/// The results an [`SdJwtValidationError::Signatures`] holds.
fn signatures(error: SdJwtValidationError) -> Vec<SignatureResult> {
    match error {
        SdJwtValidationError::Signatures(results) => results,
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

use Fared::{Failed, Ignored, Verified};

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
    assert_eq!(es256.kid(), keys.es256.kid());
    assert_eq!(ml_dsa.kid(), keys.ml_dsa.kid());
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
            sd_jwt.signatures()[0].to_compact()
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
        sd_jwt.signatures()[1].to_compact()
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
        let mut expected = [("ES256", Verified), ("ML-DSA-65", Verified)];
        expected[index].1 = Failed;

        // Both count: one bad signature refuses the credential, though the other verifies.
        for options in [options(), accepting([ES256, MlDsa65])] {
            let error = validator
                .validate_json(&tampered, &options)
                .await
                .unwrap_err();
            assert_eq!(
                error.to_string(),
                format!(
                    "signature {index} in `{failed}` did not validate: signature: signature verification failed"
                )
            );
            let results = signatures(error);
            assert_eq!(fared(&results), expected);
            assert!(is_invalid_signature(failure(&results, index)));
            // Both keys were looked for: a failure does not end the walk.
            assert_eq!(asked.take().len(), 2);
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
        (options(), [("ES256", Failed), ("ML-DSA-65", Failed)]),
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
        if expected == [("ES256", Failed), ("ML-DSA-65", Failed)] {
            assert_eq!(
                error.to_string(),
                "signature 0 in `ES256` did not validate: signature: signature verification failed (1 more failed)"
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

    // Each signature value under the other's protected header.
    let moved = changed(&sd_jwt, "/signatures", |signatures| {
        let first = signatures[0]["signature"].take();
        signatures[0]["signature"] = signatures[1]["signature"].take();
        signatures[1]["signature"] = first;
    });

    let results = signatures(
        validator
            .validate_json(&moved, &options())
            .await
            .unwrap_err(),
    );
    assert_eq!(fared(&results), [("ES256", Failed), ("ML-DSA-65", Failed)]);
    assert!(matches!(
        failure(&results, 0),
        SdJwtValidationError::Validation(ValidationError::Signature(
            VerificationError::InvalidSignatureLength {
                expected: 64,
                actual: 3309
            }
        ))
    ));
    assert!(matches!(
        failure(&results, 1),
        SdJwtValidationError::Validation(ValidationError::Signature(_))
    ));
    // A verifier of one algorithm is not fooled either.
    for alg in [ES256, MlDsa65] {
        validator
            .validate_json(&moved, &accepting([alg]))
            .await
            .unwrap_err();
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
    assert_eq!(fared(&results), [("ML-DSA-65", Failed), ("ES256", Failed)]);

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
        let mut expected = [("ES256", Verified), ("ES256", Verified)];
        expected[index].1 = Failed;
        assert_eq!(fared(&results), expected);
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
    assert_eq!(sd_jwt.signatures()[1].kid(), keys.stranger.kid());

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
    }
}

#[tokio::test]
async fn more_signatures_than_the_bound_are_refused() {
    let keys = keys().await;
    let signers: Vec<&dyn Signer> = (0..9).map(|_| &keys.es256 as &dyn Signer).collect();

    assert_eq!(JsonJws::MAX_SIGNATURES, 8);
    assert!(matches!(
        builder().sign_json(&signers).await,
        Err(SdJwtVcError::SdJwt(SdJwtError::Jws(
            JwsError::TooManySignatures { count: 9, max: 8 }
        )))
    ));
    let eight = builder().sign_json(&signers[..8]).await.unwrap();
    let (validator, asked) = validator(&keys);
    let validated = validator.validate_json(&eight, &options()).await.unwrap();
    assert_eq!(validated.signatures.len(), 8);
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
async fn the_claims_are_checked_once_the_signatures_hold() {
    let keys = keys().await;
    let (validator, _) = validator(&keys);
    let sd_jwt = issue(&keys).await;

    // Expired at the validation time: an error of the credential, not of a signature.
    let later = SdJwtValidationOptions::new().with_time(TimeOptions::at(
        Timestamp::from_unix_seconds(1_883_000_001).unwrap(),
    ));
    assert!(matches!(
        validator.validate_json(&sd_jwt, &later).await.unwrap_err(),
        SdJwtValidationError::Validation(ValidationError::Expired { .. })
    ));

    // A disclosure of nothing in the payload fails each signature that counts alike.
    let stray = changed(&sd_jwt, "/signatures/0/header/disclosures", |disclosures| {
        disclosures
            .as_array_mut()
            .unwrap()
            .push(json!(encode(br#"["salt","nickname","Jo"]"#)));
    });
    let results = signatures(
        validator
            .validate_json(&stray, &accepting([ES256]))
            .await
            .unwrap_err(),
    );
    assert_eq!(fared(&results), [("ES256", Failed), ("ML-DSA-65", Ignored)]);
    assert!(matches!(
        failure(&results, 0),
        SdJwtValidationError::Credential(SdJwtVcError::SdJwt(SdJwtError::UnusedDisclosure(_)))
    ));
}

// ---------------------------------------------------------------------------------------------
// Headers
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn each_counting_signature_passes_the_header_checks_of_a_compact_sd_jwt() {
    let keys = keys().await;
    let (validator, asked) = validator(&keys);
    let claims = builder().claims().to_map();
    let sign = |typ: &'static str| {
        let claims = claims.clone();
        let keys = &keys;
        async move {
            let headers = [
                JwsHeader::for_signer(&keys.es256).with_typ(TYP),
                JwsHeader::for_signer(&keys.ml_dsa).with_typ(typ),
            ];
            SdJwtBuilder::new(claims)
                .sign_json(&[(&headers[0], &keys.es256), (&headers[1], &keys.ml_dsa)])
                .await
                .unwrap()
        }
    };

    // The second signature's protected header has another `typ`.
    let sd_jwt = sign("jwt").await;
    for options in [options(), accepting([MlDsa65])] {
        let results = signatures(
            validator
                .validate_json(&sd_jwt, &options)
                .await
                .unwrap_err(),
        );
        assert!(
            matches!(
                failure(&results, 1),
                SdJwtValidationError::Credential(SdJwtVcError::UnexpectedTyp(typ)) if typ == "jwt"
            ),
            "{results:?}"
        );
    }
    asked.take();
    // The signature was refused for its `typ` before its key was looked for.
    signatures(
        validator
            .validate_json(&sd_jwt, &accepting([MlDsa65]))
            .await
            .unwrap_err(),
    );
    assert_eq!(asked.take().len(), 0);
    let validated = validator
        .validate_json(&sd_jwt, &accepting([ES256]))
        .await
        .unwrap();
    assert_eq!(
        fared(&validated.signatures),
        [("ES256", Verified), ("ML-DSA-65", Ignored)]
    );

    // The pre-standard `typ` on one signature, when the options reject it.
    let sd_jwt = sign(LEGACY_TYP).await;
    validator.validate_json(&sd_jwt, &options()).await.unwrap();
    let results = signatures(
        validator
            .validate_json(&sd_jwt, &options().rejecting_legacy_typ())
            .await
            .unwrap_err(),
    );
    assert_eq!(
        fared(&results),
        [("ES256", Verified), ("ML-DSA-65", Failed)]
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
    let headers = [
        JwsHeader::new(ES256).with_typ(TYP),
        JwsHeader::new(MlDsa65).with_typ(TYP),
    ];
    let unnamed = SdJwtBuilder::new(claims)
        .conceal(["given_name"])
        .sign_json(&[(&headers[0], &keys.es256), (&headers[1], &keys.ml_dsa)])
        .await
        .unwrap();
    let with_unprotected = |parameters: [Value; 2]| {
        let mut jws = unnamed.jws().clone();
        for (index, parameters) in parameters.iter().enumerate() {
            for (name, value) in parameters.as_object().unwrap() {
                jws.set_unprotected(index, name, value.clone()).unwrap();
            }
        }
        SdJwtJson::from_jws(jws).unwrap()
    };

    // No signature names its key.
    let results = signatures(
        validator
            .validate_json(&unnamed, &options())
            .await
            .unwrap_err(),
    );
    assert!(matches!(
        failure(&results, 0),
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
    assert!(is_invalid_signature(failure(&results, 0)));
    assert!(matches!(
        failure(&results, 1),
        SdJwtValidationError::Validation(
            ValidationError::Signature(_) | ValidationError::IssuerMismatch { .. }
        )
    ));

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
            [("ES256", Verified), ("ML-DSA-65", Failed)],
            "{name}"
        );
        let error = failure(&results, 1);
        assert!(
            matches!(error, SdJwtValidationError::UnprotectedHeaderParameter(found) if found == name),
            "{name}: {error:?}"
        );
        assert_eq!(
            error.to_string(),
            format!("unprotected header parameter `{name}` is not accepted")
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
            ("ES256", Verified),
            ("ML-DSA-65", Verified),
            ("SLH-DSA-SHA2-128s", Failed)
        ]
    );
    assert!(matches!(
        failure(&results, 2),
        SdJwtValidationError::Validation(ValidationError::Jws(JwsError::UnsupportedAlgorithm(alg)))
            if alg == "SLH-DSA-SHA2-128s"
    ));
    assert_eq!(asked.take().len(), 2);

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

    // One signature in an algorithm that is not accepted: refused in both serializations, as
    // a disallowed algorithm in the compact one and as no signature that counts in the other.
    assert!(matches!(
        validator
            .validate(presented.sd_jwt(), &accepting([ES256]))
            .await
            .unwrap_err(),
        SdJwtValidationError::Validation(ValidationError::DisallowedAlgorithm(MlDsa65))
    ));
    let results = signatures(
        validator
            .validate_json(&flattened, &accepting([ES256]))
            .await
            .unwrap_err(),
    );
    assert_eq!(fared(&results), [("ML-DSA-65", Ignored)]);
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
    assert_eq!(one.signatures()[0].kid(), keys.es256.kid());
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
        assert!(matches!(
            results[1 - index].outcome,
            SignatureOutcome::Verified(_)
        ));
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
            SdJwtValidationError::CredentialV2(SdJwtCredentialV2Error::UnexpectedTyp(_))
        ));
    }
    // Nor the other way around.
    let results = signatures(
        validator
            .validate_json(&sd_jwt, &options())
            .await
            .unwrap_err(),
    );
    assert!(matches!(
        failure(&results, 0),
        SdJwtValidationError::Credential(SdJwtVcError::VcdmPayload)
    ));

    let error = builder_v2()
        .with_kid("did:web:issuer.example#es256")
        .sign_json(&[&keys.es256, &keys.ml_dsa])
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        SdJwtCredentialV2Error::SdJwt(SdJwtError::Format(_))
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

/// The validated types cross a `catch_unwind` boundary, with their results, as they did before
/// they carried results.
#[test]
fn validated_credentials_are_unwind_safe() {
    fn assert_unwind_safe<T: std::panic::UnwindSafe + std::panic::RefUnwindSafe>() {}
    assert_unwind_safe::<identity_kit::sd_jwt_vc::ValidatedSdJwtVc>();
    assert_unwind_safe::<identity_kit::sd_jwt_vc::ValidatedSdJwtCredentialV2>();
    assert_unwind_safe::<SignatureResult>();
}
