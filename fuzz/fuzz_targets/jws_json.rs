//! JWS JSON Serialization and the SD-JWT in it (RFC 7515 §7.2, RFC 9901 §8): arbitrary
//! documents never panic, parse exactly what they print in both syntaxes, never carry more
//! signatures than the bound, and give for each signature the compact JWS and the compact
//! SD-JWT of the same header, payload, signature and disclosures.
//!
//! What parses as an SD-JWT is validated as an SD-JWT VC and as a VCDM 2.0 credential, with
//! the keys of a fixed issuer: a signature is reported verified only when it verifies under
//! one of them, a validated SD-JWT has a verified signature in every required algorithm and
//! no two by one key, and an SD-JWT of one signature validates exactly when its compact
//! serialization does.
//!
//! The input is a JWS in the general or the flattened JWS JSON Serialization.
#![no_main]

use std::future::Future;
use std::pin::pin;
use std::sync::LazyLock;
use std::task::{Context, Poll, Waker};

use identity_kit::jose::{CompactJws, DefaultVerifier, JsonJws, Jwk, JwsAlgorithm};
use identity_kit::resolver::{KeyReference, KeyResolutionError, KeyResolver, KeyRole};
use identity_kit::sd_jwt_vc::validation::{KeyBindingOptions, SdJwtValidationOptions};
use identity_kit::sd_jwt_vc::{
    HashAlgorithm, SdJwt, SdJwtCredentialValidator, SdJwtJson, SdJwtValidationError,
    SignatureOutcome, SignatureResult,
};
use identity_kit::vc::Timestamp;
use identity_kit::vc::validation::TimeOptions;
use libfuzzer_sys::fuzz_target;

/// Runs a future that never waits: the resolver below answers at once.
fn block_on<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("a stub future is never pending"),
    }
}

/// The issuer of the hand-made seeds, `did:web:issuer.example`: its verification method
/// `#es256` is the P-256 key of RFC 7515 Appendix A.3, `#eddsa` the Ed25519 key of RFC 8037
/// Appendix A.
static ISSUER_KEYS: LazyLock<[(&str, Jwk); 2]> = LazyLock::new(|| {
    [
        (
            "did:web:issuer.example#es256",
            serde_json::from_str(
                r#"{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}"#,
            )
            .expect("a valid JWK"),
        ),
        (
            "did:web:issuer.example#eddsa",
            serde_json::from_str(
                r#"{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#,
            )
            .expect("a valid JWK"),
        ),
    ]
});

/// Resolves the two verification methods of the issuer and nothing else.
#[derive(Debug)]
struct IssuerKeys;

#[async_trait::async_trait]
impl KeyResolver for IssuerKeys {
    async fn resolve_key(
        &self,
        reference: &KeyReference,
        _: KeyRole,
    ) -> Result<Jwk, KeyResolutionError> {
        let KeyReference::DidUrl(url) = reference else {
            return Err(KeyResolutionError::msg("not a verification method"));
        };
        ISSUER_KEYS
            .iter()
            .find(|(id, _)| url.as_str() == *id)
            .map(|(_, key)| key.clone())
            .ok_or_else(|| KeyResolutionError::msg("no such verification method"))
    }
}

/// The time the seeds are valid at, and the audience and nonce of their key binding.
const NOW: i64 = 1_700_000_000;
const AUDIENCE: &str = "https://verifier.example.org";
const NONCE: &str = "1234567890";

/// The P-256 keys of RFC 7515 Appendix A.3 and RFC 9901 Appendix A.5.
static KEYS: LazyLock<[Jwk; 2]> = LazyLock::new(|| {
    [
        serde_json::from_str(
            r#"{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}"#,
        )
        .expect("a valid JWK"),
        serde_json::from_str(
            r#"{"kty":"EC","crv":"P-256","x":"b28d4MwZMjw8-00CG4xfnn9SLMVMM19SlqZpVb_uNtQ","y":"Xv5zWwuoaTgdS6hV43yI6gBwTnjukmFQQnJ_kCxzqk8"}"#,
        )
        .expect("a valid JWK"),
    ]
});

fn exercise_jws(jws: &JsonJws) {
    let count = jws.signatures().len();
    assert!((1..=JsonJws::MAX_SIGNATURES).contains(&count));
    assert!(!jws.is_flattened() || count == 1);

    let text = jws.to_string();
    assert_eq!(JsonJws::parse(&text).ok().as_ref(), Some(jws));
    let general = jws.clone().into_general();
    assert!(!general.is_flattened());
    assert_eq!(general.signatures(), jws.signatures());
    assert_eq!(JsonJws::parse(&general.to_string()).ok(), Some(general));
    match jws.clone().into_flattened() {
        Ok(flattened) => {
            assert_eq!(count, 1);
            assert_eq!(flattened.signatures(), jws.signatures());
            assert_eq!(JsonJws::parse(&flattened.to_string()).ok(), Some(flattened));
        }
        Err(_) => assert!(count > 1),
    }

    for signature in jws.signatures() {
        // `alg` is integrity protected, and no parameter stands in both headers.
        assert!(signature.protected_header().contains_key("alg"));
        for name in signature.unprotected_header().keys() {
            assert!(!signature.protected_header().contains_key(name));
            assert!(name != "crit" && name != "b64");
        }
        // The compact serialization has no place for an unprotected header parameter.
        let compact = signature.to_compact();
        assert_eq!(compact.is_ok(), signature.unprotected_header().is_empty());
        if let Ok(compact) = &compact {
            assert!(compact.as_bytes().starts_with(&signature.signing_input()));
            assert_eq!(compact.matches('.').count(), 2);
        }
        let _ = signature.alg_name();
        assert!(signature.protected_kid().is_none() || signature.unprotected_kid().is_none());
        // What decodes is the compact JWS of this signature, in an algorithm this crate knows.
        let Ok(decoded) = signature.decode() else {
            continue;
        };
        assert!(
            decoded
                .as_str()
                .as_bytes()
                .starts_with(&signature.signing_input())
        );
        if let Ok(compact) = &compact {
            assert_eq!(decoded.as_str(), compact);
        }
        let compact = decoded.as_str().to_owned();
        assert_eq!(Some(decoded.alg()), signature.alg());
        assert_eq!(decoded.payload(), jws.payload());
        assert_eq!(decoded.signature(), signature.signature());
        assert!(CompactJws::decode(&compact).is_ok());
        let flattened = JsonJws::from_compact(&decoded).expect("a decoded signature converts");
        assert_eq!(flattened.signatures()[0].to_compact().ok(), Some(compact));
        for key in KEYS.iter() {
            // Verification never panics; it succeeds only for a genuine signature, which the
            // input carries when it is a specification vector.
            let _ = decoded.verify(&DefaultVerifier, key);
        }
    }

    // Any signature but the only one can be removed, and the others stay as they are.
    for index in 0..=count {
        let mut fewer = jws.clone();
        match fewer.remove_signature(index) {
            Ok(removed) => {
                assert!(count > 1 && index < count);
                assert_eq!(removed, jws.signatures()[index]);
                assert_eq!(fewer.signatures().len(), count - 1);
                assert_eq!(JsonJws::parse(&fewer.to_string()).ok(), Some(fewer));
            }
            Err(_) => {
                assert!(count == 1 || index == count);
                assert_eq!(&fewer, jws);
            }
        }
    }
}

/// Checks the results of a validation that succeeded under `options`.
fn check_validated(
    sd_jwt: &SdJwtJson,
    options: &SdJwtValidationOptions,
    issuer_key: &KeyReference,
    results: &[SignatureResult],
) {
    assert_eq!(results.len(), sd_jwt.signatures().len());
    let mut keys: Vec<&Jwk> = Vec::new();
    let mut first = None;
    for (index, (result, signature)) in results.iter().zip(sd_jwt.signatures()).enumerate() {
        assert_eq!(result.index, index);
        assert_eq!(result.algorithm, signature.alg_name());
        match &result.outcome {
            SignatureOutcome::Verified(reference) => {
                // Verified means verified: the signature holds under a key of the issuer,
                // in an accepted algorithm, and under no key another signature used.
                let alg = signature.alg().expect("a verified signature has a known `alg`");
                assert!(options.accepted_algorithms.accepts(alg));
                let jws = signature.decode().expect("a verified signature decodes");
                let KeyReference::DidUrl(url) = reference else {
                    panic!("the resolver resolves DID URLs only, not {reference:?}");
                };
                let (_, key) = ISSUER_KEYS
                    .iter()
                    .find(|(id, _)| url.as_str() == *id)
                    .expect("a verified signature names a key of the issuer");
                assert!(jws.verify(&DefaultVerifier, key).is_ok());
                assert!(!keys.contains(&key));
                keys.push(key);
                first.get_or_insert(reference);
            }
            SignatureOutcome::Ignored => {
                assert!(options.accepted_algorithms.is_restricted());
                assert!(
                    signature
                        .alg()
                        .is_none_or(|alg| !options.accepted_algorithms.accepts(alg))
                );
            }
            other => panic!("a validated SD-JWT has a signature that is {other:?}"),
        }
    }
    assert_eq!(first, Some(issuer_key));
    for required in &options.required_algorithms {
        assert!(results.iter().any(|result| {
            matches!(result.outcome, SignatureOutcome::Verified(_))
                && result.algorithm == required.to_string()
        }));
    }
}

/// Checks the results an error carries.
fn check_refused(sd_jwt: &SdJwtJson, error: &SdJwtValidationError) {
    let _ = error.to_string();
    let SdJwtValidationError::Signatures { results, source } = error else {
        return;
    };
    assert_eq!(results.len(), sd_jwt.signatures().len());
    let failed = results
        .iter()
        .any(|result| matches!(result.outcome, SignatureOutcome::Failed(_)));
    // Either a signature failed, which is the source, or none counts.
    assert_eq!(source.is_some(), failed);
    assert!(
        failed
            || results
                .iter()
                .all(|result| matches!(result.outcome, SignatureOutcome::Ignored))
    );
    // Nothing is examined after a failure.
    let after_failure = results
        .iter()
        .skip_while(|result| !matches!(result.outcome, SignatureOutcome::Failed(_)))
        .skip(1);
    for result in after_failure {
        assert!(!matches!(result.outcome, SignatureOutcome::Verified(_)));
    }
}

fn exercise_validation(sd_jwt: &SdJwtJson) {
    let validator = SdJwtCredentialValidator::new(IssuerKeys, DefaultVerifier);
    let time = TimeOptions::at(Timestamp::from_unix_seconds(NOW).expect("a valid time"));
    let options = SdJwtValidationOptions::new().with_time(time);
    let bound = options
        .clone()
        .with_key_binding(KeyBindingOptions::new(AUDIENCE, NONCE).with_time(time));
    let all_options = [
        options.clone(),
        bound,
        options.clone().with_accepted_algorithms([JwsAlgorithm::ES256]),
        options.clone().with_accepted_algorithms(JwsAlgorithm::ALL),
        options
            .clone()
            .with_required_algorithms([JwsAlgorithm::ES256, JwsAlgorithm::EdDSA]),
    ];
    for options in &all_options {
        match block_on(validator.validate_json(sd_jwt, options)) {
            Ok(validated) => {
                check_validated(sd_jwt, options, &validated.issuer_key, &validated.signatures);
                assert_eq!(validated.key_binding.is_some(), options.key_binding.is_some());
            }
            Err(error) => check_refused(sd_jwt, &error),
        }
        match block_on(validator.validate_json_v2(sd_jwt, options)) {
            Ok(validated) => {
                check_validated(sd_jwt, options, &validated.issuer_key, &validated.signatures);
            }
            Err(error) => check_refused(sd_jwt, &error),
        }
    }

    // One signature that the compact serialization can carry: the two serializations
    // validate alike.
    if sd_jwt.signatures().len() == 1
        && let Ok(compact) = sd_jwt.to_compact(0)
    {
        for options in &all_options {
            assert_eq!(
                block_on(validator.validate_json(sd_jwt, options)).is_ok(),
                block_on(validator.validate(&compact, options)).is_ok()
            );
            assert_eq!(
                block_on(validator.validate_json_v2(sd_jwt, options)).is_ok(),
                block_on(validator.validate_v2(&compact, options)).is_ok()
            );
        }
    }
}

fn exercise_sd_jwt(sd_jwt: &SdJwtJson) {
    let text = sd_jwt.to_string();
    assert_eq!(SdJwtJson::parse(&text).ok().as_ref(), Some(sd_jwt));
    assert_eq!(
        SdJwtJson::from_jws(sd_jwt.jws().clone()).ok().as_ref(),
        Some(sd_jwt)
    );
    // `disclosures` and `kb_jwt` stand in the first unprotected header and nowhere else.
    for (index, signature) in sd_jwt.signatures().iter().enumerate() {
        for name in [SdJwtJson::DISCLOSURES, SdJwtJson::KB_JWT] {
            assert!(!signature.protected_header().contains_key(name));
            assert!(index == 0 || !signature.unprotected_header().contains_key(name));
        }
    }
    // The first unprotected header always has `disclosures`, as the SD-JWT has them.
    let written = sd_jwt.signatures()[0]
        .unprotected_header()
        .get(SdJwtJson::DISCLOSURES)
        .and_then(|disclosures| disclosures.as_array())
        .expect("`disclosures` is written");
    assert_eq!(written.len(), sd_jwt.disclosures().len());
    let bare = sd_jwt.to_compact_string_without_key_binding();
    assert!(
        bare.as_bytes()
            .starts_with(&sd_jwt.signatures()[0].signing_input())
    );
    assert_eq!(bare.matches('~').count(), sd_jwt.disclosures().len() + 1);
    let _ = sd_jwt.payload();
    let _ = sd_jwt.hash_algorithm();
    let without = sd_jwt.clone().without_key_binding();
    assert!(without.key_binding_jwt().is_none());
    assert_eq!(without.disclosures(), sd_jwt.disclosures());
    let _ = sd_jwt.clone().into_general();
    let _ = sd_jwt.clone().into_flattened();

    // A signature is removed, but not the only one, and not the first from under a key
    // binding JWT; the disclosures and the key binding JWT stay.
    for index in 0..sd_jwt.signatures().len() {
        let mut fewer = sd_jwt.clone();
        if fewer.remove_signature(index).is_ok() {
            assert!(sd_jwt.signatures().len() > 1);
            assert!(index > 0 || sd_jwt.key_binding_jwt().is_none());
            assert_eq!(fewer.disclosures(), sd_jwt.disclosures());
            assert_eq!(fewer.key_binding_jwt(), sd_jwt.key_binding_jwt());
            assert_eq!(SdJwtJson::parse(&fewer.to_string()).ok(), Some(fewer));
        } else {
            assert!(sd_jwt.signatures().len() == 1 || index == 0);
            assert_eq!(&fewer, sd_jwt);
        }
    }

    let processed = sd_jwt.process();
    for index in 0..sd_jwt.signatures().len() {
        // The compact SD-JWT of a signature has the same disclosures and processes the same;
        // that of the first is what the key binding JWT covers.
        let Ok(compact) = sd_jwt.to_compact(index) else {
            continue;
        };
        assert_eq!(compact.disclosures(), sd_jwt.disclosures());
        assert_eq!(SdJwt::parse(&compact.to_string()).ok().as_ref(), Some(&compact));
        assert_eq!(compact.process().ok(), processed.as_ref().ok().cloned());
        if index == 0 {
            assert_eq!(compact.key_binding_jwt(), sd_jwt.key_binding_jwt());
            assert_eq!(compact.to_string_without_key_binding(), bare);
            assert_eq!(
                compact.sd_hash(HashAlgorithm::Sha256),
                sd_jwt.sd_hash(HashAlgorithm::Sha256)
            );
            let flattened = SdJwtJson::from_compact(&compact).expect("a compact SD-JWT converts");
            assert!(flattened.jws().is_flattened());
            assert_eq!(flattened.to_compact(0).ok(), Some(compact));
        } else {
            assert!(compact.key_binding_jwt().is_none());
        }
    }

    let Ok(processed) = processed else {
        return;
    };
    let all = sd_jwt
        .select(|_| true)
        .expect("selecting everything processes");
    assert_eq!(all.process().ok().as_ref(), Some(&processed));
    assert_eq!(all.signatures().len(), sd_jwt.signatures().len());
    assert!(all.key_binding_jwt().is_none());
    let none = sd_jwt
        .select(|_| false)
        .expect("selecting nothing processes");
    assert!(none.disclosures().is_empty());
    assert_eq!(
        none.signatures()[0]
            .unprotected_header()
            .get(SdJwtJson::DISCLOSURES),
        Some(&serde_json::Value::Array(Vec::new()))
    );
    let hidden = none
        .process()
        .expect("an SD-JWT without disclosures processes");
    assert_eq!(hidden.disclosed_paths().count(), 0);
    let paths: Vec<_> = processed.disclosed_paths().cloned().collect();
    let disclosed = sd_jwt.disclose(&paths).expect("disclosing every path");
    assert_eq!(disclosed.process().ok().as_ref(), Some(&processed));
}

fuzz_target!(|data: &[u8]| {
    let Ok(input) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(jws) = JsonJws::parse(input) else {
        // What is no JWS is no SD-JWT either.
        assert!(SdJwtJson::parse(input).is_err());
        return;
    };
    exercise_jws(&jws);
    // The text can be no SD-JWT where its JWS is one: with `disclosures` or `kb_jwt` as a
    // member outside the unprotected header, which the JWS does not keep.
    if let Ok(sd_jwt) = SdJwtJson::parse(input) {
        assert_eq!(SdJwtJson::from_jws(jws).ok().as_ref(), Some(&sd_jwt));
        exercise_sd_jwt(&sd_jwt);
        exercise_validation(&sd_jwt);
    }
});
