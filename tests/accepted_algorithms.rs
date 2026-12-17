//! The accepted algorithms of every validator: a `did:key` issuer signs with EdDSA (the key of
//! RFC 8037 Appendix A.1), a `did:jwk` holder with ES256 (the key of RFC 7515 Appendix A.3).
//! Each validator accepts a signature in a listed algorithm, refuses one in another with its
//! own error before it looks for the key (a resolver records every key it is asked for), reads
//! an empty list as no algorithm at all, and accepts every algorithm when it has no list.
#![cfg(all(feature = "sd-jwt", feature = "did-key", feature = "did-jwk"))]
#![expect(deprecated, reason = "tests the deprecated VCDM 1.1 JWT profile too")]

mod common;

use identity_kit::did::{Did, Uri};
use identity_kit::jose::{AcceptedAlgorithms, DefaultVerifier, JwsAlgorithm, JwsError, JwsHeader};
use identity_kit::resolver::{CompositeKeyResolver, JwkResolver, KeyReference, KeyRole, Resolver};
use identity_kit::sd_jwt_vc::validation::{
    KeyBindingOptions, KeyBindingPolicy, SdJwtValidationOptions,
};
use identity_kit::sd_jwt_vc::{
    Confirmation, KeyBinding, SdJwtCredentialV2, SdJwtCredentialV2Builder,
    SdJwtCredentialValidator, SdJwtValidationError, SdJwtVc, SdJwtVcBuilder,
};
use identity_kit::vc::validation::{
    CredentialValidationOptions, FailFast, JwtCredentialValidator, JwtPresentationValidator,
    PresentationValidationError, PresentationValidationOptions, StatusPolicy, TimeOptions,
    ValidationError,
};
use identity_kit::vc::{
    Credential, CredentialV2, EnvelopedVc, Jwt, JwtClaims, Presentation, PresentationV2, Subject,
    Timestamp,
};

use common::fixtures::{
    AUDIENCE, AskedRoles, NONCE, RecordingRoles, expires_at, holder, issued_at, issuer, now,
    resolver,
};

use JwsAlgorithm::{ES256, EdDSA, MlDsa65};

/// The lists the tests walk a validator through, with whether each accepts `alg`: no list,
/// lists with `alg`, lists without it, and the empty list.
fn lists(alg: JwsAlgorithm) -> Vec<(AcceptedAlgorithms, bool)> {
    let mut others = [EdDSA, ES256, MlDsa65]
        .into_iter()
        .filter(|other| *other != alg);
    let (other, third) = (others.next().unwrap(), others.next().unwrap());
    vec![
        (AcceptedAlgorithms::any(), true),
        (AcceptedAlgorithms::only([alg]), true),
        (AcceptedAlgorithms::only([other, alg, third]), true),
        (AcceptedAlgorithms::only([other]), false),
        (AcceptedAlgorithms::only([other, third]), false),
        (AcceptedAlgorithms::only([]), false),
    ]
}

/// A token of `header` and `payload` as they are written, signed by the issuer's Ed25519 key.
fn sign_raw(header: &str, payload: &[u8]) -> String {
    use ed25519_dalek::Signer as _;
    let input = format!(
        "{}.{}",
        common::encode(header.as_bytes()),
        common::encode(payload)
    );
    let signature = issuer().signer.key.sign(input.as_bytes());
    format!("{input}.{}", common::encode(&signature.to_bytes()))
}

fn recording() -> (RecordingRoles<Resolver>, AskedRoles) {
    RecordingRoles::new(resolver())
}

fn at_now() -> TimeOptions {
    TimeOptions::at(now())
}

fn credential_options() -> CredentialValidationOptions {
    CredentialValidationOptions::new().with_time(at_now())
}

fn presentation_error(error: PresentationValidationError) -> ValidationError {
    match error {
        PresentationValidationError {
            presentation: Some(error),
            ..
        } => *error,
        other => panic!("expected an error of the presentation, got {other:?}"),
    }
}

/// The error of the one credential that failed, at index 0.
fn credential_error(error: PresentationValidationError) -> ValidationError {
    assert!(error.presentation.is_none(), "{error:?}");
    let mut errors: Vec<_> = error.credentials.into_iter().collect();
    assert_eq!(errors.len(), 1, "{errors:?}");
    let (index, error) = errors.remove(0);
    assert_eq!(index, 0);
    error
}

// ---------------------------------------------------------------------------------------------
// `AcceptedAlgorithms`
// ---------------------------------------------------------------------------------------------

#[test]
fn an_empty_list_accepts_nothing_and_no_list_everything() {
    let any = AcceptedAlgorithms::any();
    assert_eq!(any, AcceptedAlgorithms::default());
    assert!(!any.is_restricted());
    assert_eq!(any.algorithms(), None);
    let none = AcceptedAlgorithms::only([]);
    assert!(none.is_restricted());
    assert_ne!(none, any);
    for alg in JwsAlgorithm::ALL {
        assert!(any.accepts(*alg), "{alg}");
        assert!(!none.accepts(*alg), "{alg}");
    }

    let listed: AcceptedAlgorithms = [ES256, MlDsa65, ES256].into_iter().collect();
    assert_eq!(listed, AcceptedAlgorithms::only([MlDsa65, ES256]));
    assert_eq!(
        listed
            .algorithms()
            .unwrap()
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        [ES256, MlDsa65]
    );
    for alg in JwsAlgorithm::ALL {
        assert_eq!(
            listed.accepts(*alg),
            matches!(alg, ES256 | MlDsa65),
            "{alg}"
        );
    }

    // Every options type starts without a list.
    assert_eq!(CredentialValidationOptions::new().accepted_algorithms, any);
    assert_eq!(
        PresentationValidationOptions::new().accepted_algorithms,
        any
    );
    assert_eq!(SdJwtValidationOptions::new().accepted_algorithms, any);
    assert_eq!(
        KeyBindingOptions::new(AUDIENCE, NONCE).accepted_algorithms,
        any
    );
}

#[test]
fn arrays_slices_and_vecs_convert_into_the_list_of_them() {
    let listed = AcceptedAlgorithms::only([ES256, EdDSA]);
    assert_eq!(AcceptedAlgorithms::from([EdDSA, ES256]), listed);
    assert_eq!(AcceptedAlgorithms::from(&[EdDSA, ES256]), listed);
    assert_eq!(AcceptedAlgorithms::from(&[EdDSA, ES256][..]), listed);
    assert_eq!(AcceptedAlgorithms::from(vec![EdDSA, ES256, ES256]), listed);

    // Empty is no algorithm, whatever it converts from.
    let none = AcceptedAlgorithms::only([]);
    let empty: &[JwsAlgorithm] = &[];
    assert_eq!(AcceptedAlgorithms::from([]), none);
    assert_eq!(AcceptedAlgorithms::from(empty), none);
    assert_eq!(AcceptedAlgorithms::from(Vec::new()), none);

    // Every algorithm, listed, accepts what no list accepts and is still a list.
    let all = AcceptedAlgorithms::from(JwsAlgorithm::ALL);
    assert!(all.is_restricted());
    assert_ne!(all, AcceptedAlgorithms::any());
    for alg in JwsAlgorithm::ALL {
        assert!(all.accepts(*alg), "{alg}");
    }
}

/// A builder sets the list it is given: the one set before is gone, not added to.
#[test]
fn a_builder_replaces_the_list_set_before() {
    let any = AcceptedAlgorithms::any();
    let replaced = AcceptedAlgorithms::only([EdDSA]);
    let none = AcceptedAlgorithms::only([]);

    let options = CredentialValidationOptions::new().with_accepted_algorithms([ES256]);
    let options = options.with_accepted_algorithms([EdDSA]);
    assert_eq!(options.accepted_algorithms, replaced);
    let options = options.with_accepted_algorithms(Vec::new());
    assert_eq!(options.accepted_algorithms, none);
    let options = options.with_accepted_algorithms(AcceptedAlgorithms::any());
    assert_eq!(options.accepted_algorithms, any);

    let options = PresentationValidationOptions::new().with_accepted_algorithms([ES256]);
    let slice: &[JwsAlgorithm] = &[EdDSA];
    let options = options.with_accepted_algorithms(slice);
    assert_eq!(options.accepted_algorithms, replaced);
    let options = options.with_accepted_algorithms(AcceptedAlgorithms::any());
    assert_eq!(options.accepted_algorithms, any);

    let options = SdJwtValidationOptions::new().with_accepted_algorithms([ES256]);
    let options = options.with_accepted_algorithms(vec![EdDSA]);
    assert_eq!(options.accepted_algorithms, replaced);
    let options = options.with_accepted_algorithms(AcceptedAlgorithms::any());
    assert_eq!(options.accepted_algorithms, any);

    let options = KeyBindingOptions::new(AUDIENCE, NONCE).with_accepted_algorithms([ES256]);
    let options = options.with_accepted_algorithms([EdDSA]);
    assert_eq!(options.accepted_algorithms, replaced);
    let options = options.with_accepted_algorithms(AcceptedAlgorithms::any());
    assert_eq!(options.accepted_algorithms, any);
}

/// One list for the presentation JWT, its credentials and their key binding JWTs.
#[test]
fn one_list_for_the_presentation_and_its_credentials() {
    let any = AcceptedAlgorithms::any();
    let listed = AcceptedAlgorithms::only([ES256]);
    let options = presentation_options()
        .with_key_binding(key_binding_options())
        .with_accepted_algorithms_for_presentation_and_credentials([ES256]);
    assert_eq!(options.accepted_algorithms, listed);
    assert_eq!(options.credentials.accepted_algorithms, listed);
    assert_eq!(
        options.key_binding.as_ref().unwrap().accepted_algorithms,
        listed
    );

    // Each list is replaced, not added to.
    let replaced = AcceptedAlgorithms::only([EdDSA, MlDsa65]);
    let options =
        options.with_accepted_algorithms_for_presentation_and_credentials(vec![EdDSA, MlDsa65]);
    assert_eq!(options.accepted_algorithms, replaced);
    assert_eq!(options.credentials.accepted_algorithms, replaced);
    assert_eq!(
        options.key_binding.as_ref().unwrap().accepted_algorithms,
        replaced
    );

    // Options given after carry their own lists: the builder comes last.
    let options =
        presentation_options().with_accepted_algorithms_for_presentation_and_credentials([ES256]);
    assert!(options.key_binding.is_none());
    let options = options
        .with_credentials(credential_options())
        .with_key_binding(key_binding_options());
    assert_eq!(options.accepted_algorithms, listed);
    assert_eq!(options.credentials.accepted_algorithms, any);
    assert_eq!(options.key_binding.unwrap().accepted_algorithms, any);
}

// ---------------------------------------------------------------------------------------------
// `JwtCredentialValidator`
// ---------------------------------------------------------------------------------------------

fn credential_v2(subject: &Did) -> CredentialV2 {
    CredentialV2::new(&issuer().did, Subject::new(subject))
        .with_valid_from("2010-01-01T19:23:24Z".parse::<Timestamp>().unwrap())
        .with_valid_until("2030-01-01T19:23:24Z".parse::<Timestamp>().unwrap())
}

/// A `vc+jwt` the issuer signs with EdDSA.
async fn issue_v2() -> Jwt {
    let issuer = issuer();
    let header = JwsHeader::new(EdDSA)
        .with_typ(CredentialV2::JWT_TYP)
        .with_kid(issuer.kid.as_str());
    let claims = credential_v2(&holder().did).to_jwt_claims();
    Jwt::sign(&header, &claims, &issuer.signer).await.unwrap()
}

/// A VCDM 1.1 credential JWT the issuer signs with EdDSA.
async fn issue_vcdm11() -> Jwt {
    let issuer = issuer();
    let header = JwsHeader::new(EdDSA)
        .with_typ("JWT")
        .with_kid(issuer.kid.as_str());
    let credential = Credential::new(&issuer.did, issued_at(), Subject::new(&holder().did))
        .with_expiration_date(expires_at());
    Jwt::sign(
        &header,
        &credential.to_jwt_claims().unwrap(),
        &issuer.signer,
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn credential_jwt_is_held_to_the_list() {
    let (resolver, asked) = recording();
    let validator = JwtCredentialValidator::new(resolver, DefaultVerifier);
    let v2 = issue_v2().await;
    let vcdm11 = issue_vcdm11().await;
    for (accepted, accepts) in lists(EdDSA) {
        let mut options = credential_options();
        options.accepted_algorithms = accepted.clone();
        let results = [
            (
                validator.validate_v2(&v2, &options).await.map(|_| ()),
                asked.take(),
            ),
            (
                validator.validate(&vcdm11, &options).await.map(|_| ()),
                asked.take(),
            ),
        ];
        for (result, asked) in results {
            if accepts {
                assert!(result.is_ok(), "{accepted:?}: {result:?}");
                assert_eq!(asked, [KeyRole::Issuer], "{accepted:?}");
            } else {
                assert!(
                    matches!(result, Err(ValidationError::DisallowedAlgorithm(EdDSA))),
                    "{accepted:?}: {result:?}"
                );
                assert_eq!(asked, [], "{accepted:?}: no key is looked for");
            }
        }
    }

    // The builder sets the same list.
    let options = credential_options().with_accepted_algorithms([ES256]);
    assert_eq!(
        options.accepted_algorithms,
        AcceptedAlgorithms::only([ES256])
    );
    let error = validator.validate_v2(&v2, &options).await.unwrap_err();
    assert_eq!(error.to_string(), "algorithm `EdDSA` is not accepted");
    assert_eq!(asked.take(), []);
}

/// A signature that would not verify is not looked at either: the algorithm is refused first.
#[tokio::test]
async fn refused_algorithm_is_reported_before_anything_about_the_signature() {
    let (resolver, asked) = recording();
    let validator = JwtCredentialValidator::new(resolver, DefaultVerifier);
    let jwt = issue_v2().await;
    let (signed, _) = jwt.as_str().rsplit_once('.').unwrap();
    let forged = Jwt::new(format!("{signed}.{}", common::encode(&[1u8; 64]))).unwrap();

    let unrestricted = validator.validate_v2(&forged, &credential_options()).await;
    assert!(
        matches!(unrestricted, Err(ValidationError::Signature(_))),
        "{unrestricted:?}"
    );
    assert_eq!(asked.take(), [KeyRole::Issuer]);

    let restricted = validator
        .validate_v2(
            &forged,
            &credential_options().with_accepted_algorithms([ES256]),
        )
        .await;
    assert!(
        matches!(restricted, Err(ValidationError::DisallowedAlgorithm(EdDSA))),
        "{restricted:?}"
    );
    assert_eq!(asked.take(), []);
}

/// The list is asked once the header is decoded: a token in a refused algorithm is reported as
/// that, whatever its `typ` and its payload are.
#[tokio::test]
async fn refused_algorithm_is_reported_before_the_typ_and_the_payload_are_read() {
    let (resolver, asked) = recording();
    let validator = JwtCredentialValidator::new(resolver, DefaultVerifier);
    let issuer = issuer();
    let v2 = issue_v2().await;
    let vcdm11 = issue_vcdm11().await;
    let header = |typ: &str| format!(r#"{{"alg":"EdDSA","typ":"{typ}","kid":"{}"}}"#, issuer.kid);
    let no_claims_v2 = Jwt::new(sign_raw(&header("vc+jwt"), b"not a claims set")).unwrap();
    let no_claims_vcdm11 = Jwt::new(sign_raw(&header("JWT"), b"not a claims set")).unwrap();

    // Each token is of the other profile, or has no claims set: without a list, that is what
    // is reported.
    let unrestricted = credential_options();
    for (jwt, of_v2) in [(&vcdm11, true), (&v2, false)] {
        let result = if of_v2 {
            validator.validate_v2(jwt, &unrestricted).await.map(|_| ())
        } else {
            validator.validate(jwt, &unrestricted).await.map(|_| ())
        };
        assert!(
            matches!(result, Err(ValidationError::UnexpectedTyp { .. })),
            "{result:?}"
        );
    }
    let result = validator.validate_v2(&no_claims_v2, &unrestricted).await;
    assert!(
        matches!(result, Err(ValidationError::Payload(_))),
        "{result:?}"
    );
    let result = validator.validate(&no_claims_vcdm11, &unrestricted).await;
    assert!(
        matches!(result, Err(ValidationError::Payload(_))),
        "{result:?}"
    );
    assert_eq!(asked.take(), []);

    // With a list that refuses its algorithm, the algorithm is.
    let restricted = credential_options().with_accepted_algorithms([ES256]);
    let results = [
        validator
            .validate_v2(&vcdm11, &restricted)
            .await
            .map(|_| ()),
        validator
            .validate_v2(&no_claims_v2, &restricted)
            .await
            .map(|_| ()),
        validator.validate(&v2, &restricted).await.map(|_| ()),
        validator
            .validate(&no_claims_vcdm11, &restricted)
            .await
            .map(|_| ()),
    ];
    for result in results {
        assert!(
            matches!(result, Err(ValidationError::DisallowedAlgorithm(EdDSA))),
            "{result:?}"
        );
    }
    assert_eq!(asked.take(), []);
}

/// A list holds algorithms this crate knows. A token whose `alg` is another name is no `Jwt`
/// to begin with: it is refused when it is decoded, before any list is asked.
#[test]
fn an_algorithm_the_crate_does_not_know_never_reaches_a_list() {
    let kid = issuer().kid;
    let payload = serde_json::to_vec(&credential_v2(&holder().did).to_jwt_claims()).unwrap();
    for name in ["HS256", "none", "eddsa", "EdDSA ", "Ed25519"] {
        let header = format!(r#"{{"alg":"{name}","typ":"vc+jwt","kid":"{kid}"}}"#);
        let error = Jwt::new(sign_raw(&header, &payload)).unwrap_err();
        assert!(
            matches!(&error, JwsError::UnsupportedAlgorithm(found) if found == name),
            "{name}: {error:?}"
        );
    }
    let header = format!(r#"{{"alg":["EdDSA"],"typ":"vc+jwt","kid":"{kid}"}}"#);
    let error = Jwt::new(sign_raw(&header, &payload)).unwrap_err();
    assert!(
        matches!(error, JwsError::UnsupportedAlgorithm(_)),
        "{error:?}"
    );
}

/// A header that names `alg` twice is read one way, the last `alg` it names, by the list and
/// by the verification alike: no list accepts the token for an algorithm it is not verified
/// with.
#[tokio::test]
async fn a_header_with_alg_twice_is_held_to_the_list_by_the_algorithm_it_verifies_with() {
    let (resolver, asked) = recording();
    let validator = JwtCredentialValidator::new(resolver, DefaultVerifier);
    let kid = issuer().kid;
    let payload = serde_json::to_vec(&credential_v2(&holder().did).to_jwt_claims()).unwrap();
    for (header, read_as) in [
        (
            format!(r#"{{"alg":"ES256","alg":"EdDSA","typ":"vc+jwt","kid":"{kid}"}}"#),
            EdDSA,
        ),
        (
            format!(r#"{{"alg":"EdDSA","alg":"ES256","typ":"vc+jwt","kid":"{kid}"}}"#),
            ES256,
        ),
    ] {
        let jwt = Jwt::new(sign_raw(&header, &payload)).unwrap();
        assert_eq!(jwt.decode().unwrap().alg(), read_as);
        for listed in [ES256, EdDSA] {
            let options = credential_options().with_accepted_algorithms([listed]);
            let result = validator.validate_v2(&jwt, &options).await;
            let asked = asked.take();
            if listed != read_as {
                assert!(
                    matches!(result, Err(ValidationError::DisallowedAlgorithm(found)) if found == read_as),
                    "{header} under {listed}: {result:?}"
                );
                assert_eq!(asked, [], "{header} under {listed}");
            } else if read_as == EdDSA {
                // The signature is the issuer's, in EdDSA.
                assert!(result.is_ok(), "{header} under {listed}: {result:?}");
                assert_eq!(asked, [KeyRole::Issuer]);
            } else {
                // Read as ES256, the issuer's Ed25519 key does not verify it.
                assert!(
                    matches!(result, Err(ValidationError::Signature(_))),
                    "{header} under {listed}: {result:?}"
                );
                assert_eq!(asked, [KeyRole::Issuer]);
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// `JwtPresentationValidator`
// ---------------------------------------------------------------------------------------------

/// `claims` for the verifier's audience and nonce, signed by the holder with ES256 under `typ`.
async fn sign_presentation(claims: JwtClaims, typ: &str) -> Jwt {
    let holder = holder();
    let claims = claims
        .with_aud(AUDIENCE)
        .with_claim("nonce", NONCE)
        .with_iat("2024-01-01T00:00:00Z".parse::<Timestamp>().unwrap())
        .with_exp("2026-01-01T00:00:00Z".parse::<Timestamp>().unwrap());
    let header = JwsHeader::new(ES256)
        .with_typ(typ)
        .with_kid(holder.kid.as_str());
    Jwt::sign(&header, &claims, &holder.signer).await.unwrap()
}

/// A `vp+jwt` by the holder enveloping `credentials`.
async fn present_v2(credentials: impl IntoIterator<Item = EnvelopedVc>) -> Jwt {
    let presentation = credentials.into_iter().fold(
        PresentationV2::new()
            .with_id(Uri::parse("urn:uuid:3978344f-8596-4c3a-a978-8fcaba3903c5").unwrap())
            .with_holder(&holder().did),
        PresentationV2::with_credential,
    );
    sign_presentation(presentation.to_jwt_claims(), PresentationV2::JWT_TYP).await
}

/// A VCDM 1.1 presentation JWT by the holder of `credentials`.
async fn present_vcdm11(credentials: Vec<Jwt>) -> Jwt {
    let mut presentation = Presentation::new().with_holder(&holder().did);
    presentation.verifiable_credential = credentials;
    sign_presentation(presentation.to_jwt_claims().unwrap(), "JWT").await
}

fn presentation_options() -> PresentationValidationOptions {
    PresentationValidationOptions::new()
        .with_time(at_now())
        .with_audience(AUDIENCE)
        .with_nonce(NONCE)
        .with_credentials(credential_options())
}

#[tokio::test]
async fn presentation_jwt_is_held_to_its_own_list() {
    let (resolver, asked) = recording();
    let validator = JwtPresentationValidator::new(resolver, DefaultVerifier);
    let v2 = present_v2([EnvelopedVc::from_jwt(&issue_v2().await)]).await;
    let vcdm11 = present_vcdm11(vec![issue_vcdm11().await]).await;

    // The presentation is signed with ES256, its credential with EdDSA: the list of the
    // presentation says nothing about the credential.
    for (accepted, accepts) in lists(ES256) {
        let mut options = presentation_options();
        options.accepted_algorithms = accepted.clone();
        let results = [
            (
                validator.validate_v2(&v2, &options).await.map(|_| ()),
                asked.take(),
            ),
            (
                validator.validate(&vcdm11, &options).await.map(|_| ()),
                asked.take(),
            ),
        ];
        for (result, asked) in results {
            if accepts {
                assert!(result.is_ok(), "{accepted:?}: {result:?}");
                assert_eq!(asked, [KeyRole::Subject, KeyRole::Issuer], "{accepted:?}");
            } else {
                let error = presentation_error(result.unwrap_err());
                assert!(
                    matches!(error, ValidationError::DisallowedAlgorithm(ES256)),
                    "{accepted:?}: {error:?}"
                );
                assert_eq!(asked, [], "{accepted:?}: no key is looked for");
            }
        }
    }

    let options = presentation_options().with_accepted_algorithms([EdDSA]);
    assert_eq!(
        options.accepted_algorithms,
        AcceptedAlgorithms::only([EdDSA])
    );
    assert_eq!(
        options.credentials.accepted_algorithms,
        AcceptedAlgorithms::any()
    );
}

#[tokio::test]
async fn presented_credentials_are_held_to_the_list_of_the_credential_options() {
    let (resolver, asked) = recording();
    let validator = JwtPresentationValidator::new(resolver, DefaultVerifier);
    let v2 = present_v2([EnvelopedVc::from_jwt(&issue_v2().await)]).await;
    let vcdm11 = present_vcdm11(vec![issue_vcdm11().await]).await;

    for (accepted, accepts) in lists(EdDSA) {
        let mut credentials = credential_options();
        credentials.accepted_algorithms = accepted.clone();
        // The presentation's own list accepts its ES256 and would refuse the credential's
        // EdDSA, were it applied to the credential.
        let options = presentation_options()
            .with_accepted_algorithms([ES256])
            .with_credentials(credentials);
        let results = [
            (
                validator.validate_v2(&v2, &options).await.map(|_| ()),
                asked.take(),
            ),
            (
                validator.validate(&vcdm11, &options).await.map(|_| ()),
                asked.take(),
            ),
        ];
        for (result, asked) in results {
            if accepts {
                assert!(result.is_ok(), "{accepted:?}: {result:?}");
                assert_eq!(asked, [KeyRole::Subject, KeyRole::Issuer]);
            } else {
                let error = credential_error(result.unwrap_err());
                assert!(
                    matches!(error, ValidationError::DisallowedAlgorithm(EdDSA)),
                    "{accepted:?}: {error:?}"
                );
                assert_eq!(
                    asked,
                    [KeyRole::Subject],
                    "{accepted:?}: the holder's key only"
                );
            }
        }
    }
}

/// As for a credential: the algorithm of a presentation is refused before its `typ` and its
/// claims are read.
#[tokio::test]
async fn refused_presentation_algorithm_is_reported_before_the_typ_and_the_payload_are_read() {
    let (resolver, asked) = recording();
    let validator = JwtPresentationValidator::new(resolver, DefaultVerifier);
    let v2 = present_v2([EnvelopedVc::from_jwt(&issue_v2().await)]).await;
    let vcdm11 = present_vcdm11(vec![issue_vcdm11().await]).await;

    // Each presentation handed to the other profile: its `typ` is refused.
    let unrestricted = presentation_options();
    let error = presentation_error(validator.validate(&v2, &unrestricted).await.unwrap_err());
    assert!(
        matches!(error, ValidationError::UnexpectedTyp { .. }),
        "{error:?}"
    );
    let error = presentation_error(
        validator
            .validate_v2(&vcdm11, &unrestricted)
            .await
            .unwrap_err(),
    );
    assert!(
        matches!(error, ValidationError::UnexpectedTyp { .. }),
        "{error:?}"
    );

    // Under a list that refuses ES256, the algorithm is.
    let restricted = presentation_options().with_accepted_algorithms([EdDSA]);
    let error = presentation_error(validator.validate(&v2, &restricted).await.unwrap_err());
    assert!(
        matches!(error, ValidationError::DisallowedAlgorithm(ES256)),
        "{error:?}"
    );
    let error = presentation_error(
        validator
            .validate_v2(&vcdm11, &restricted)
            .await
            .unwrap_err(),
    );
    assert!(
        matches!(error, ValidationError::DisallowedAlgorithm(ES256)),
        "{error:?}"
    );
    assert_eq!(asked.take(), []);

    // A presentation of the right `typ` without a claims set: without a list its payload is
    // reported, under a list that refuses its algorithm the algorithm is.
    let header = |typ: &str| format!(r#"{{"alg":"EdDSA","typ":"{typ}"}}"#);
    let no_claims_v2 = Jwt::new(sign_raw(&header("vp+jwt"), b"not a claims set")).unwrap();
    let no_claims_vcdm11 = Jwt::new(sign_raw(&header("JWT"), b"not a claims set")).unwrap();
    let restricted = presentation_options().with_accepted_algorithms([ES256]);
    let errors = [
        validator.validate_v2(&no_claims_v2, &unrestricted).await,
        validator
            .validate(&no_claims_vcdm11, &unrestricted)
            .await
            .map(|_| unreachable!()),
    ];
    for error in errors {
        let error = presentation_error(error.unwrap_err());
        assert!(matches!(error, ValidationError::Payload(_)), "{error:?}");
    }
    let errors = [
        validator.validate_v2(&no_claims_v2, &restricted).await,
        validator
            .validate(&no_claims_vcdm11, &restricted)
            .await
            .map(|_| unreachable!()),
    ];
    for error in errors {
        let error = presentation_error(error.unwrap_err());
        assert!(
            matches!(error, ValidationError::DisallowedAlgorithm(EdDSA)),
            "{error:?}"
        );
    }
    assert_eq!(asked.take(), []);
}

/// The scope of each builder: a list on the presentation alone leaves the credentials and
/// their key binding JWTs to their own options, and the builder for all of them does not.
#[tokio::test]
async fn a_list_on_the_presentation_alone_leaves_its_credentials_unrestricted() {
    let (resolver, asked) = recording();
    let validator = JwtPresentationValidator::new(resolver, DefaultVerifier);
    // An ES256 presentation of an EdDSA `vc+jwt` and of an EdDSA `vc+sd-jwt` whose key binding
    // JWT is ES256.
    let sd_jwt = sd_jwt_credential_v2().await;
    let vp = present_v2([
        EnvelopedVc::from_jwt(&issue_v2().await),
        EnvelopedVc::from_sd_jwt(sd_jwt.sd_jwt()),
    ])
    .await;
    let base = || {
        presentation_options()
            .with_fail_fast(FailFast::AllErrors)
            .with_credentials(credential_options().with_status(StatusPolicy::SkipAll))
            .with_key_binding(key_binding_options())
    };

    let result = validator
        .validate_v2(&vp, &base().with_accepted_algorithms([ES256]))
        .await;
    assert_eq!(result.unwrap().credentials.len(), 2);
    assert_eq!(
        asked.take(),
        [
            KeyRole::Subject,
            KeyRole::Issuer,
            KeyRole::Issuer,
            KeyRole::Subject
        ]
    );

    let error = validator
        .validate_v2(
            &vp,
            &base().with_accepted_algorithms_for_presentation_and_credentials([ES256]),
        )
        .await
        .unwrap_err();
    assert!(error.presentation.is_none(), "{error:?}");
    assert_eq!(error.credentials.len(), 2, "{error:?}");
    for error in error.credentials.values() {
        assert!(
            matches!(error, ValidationError::DisallowedAlgorithm(EdDSA)),
            "{error:?}"
        );
    }
    assert_eq!(asked.take(), [KeyRole::Subject], "the holder's key only");

    // The key binding JWT is held to the same list: EdDSA alone refuses the presentation,
    // and with the presentation's list lifted again, the ES256 key binding JWT.
    let mut options = base().with_accepted_algorithms_for_presentation_and_credentials([EdDSA]);
    let error = presentation_error(validator.validate_v2(&vp, &options).await.unwrap_err());
    assert!(
        matches!(error, ValidationError::DisallowedAlgorithm(ES256)),
        "{error:?}"
    );
    assert_eq!(asked.take(), []);
    options.accepted_algorithms = AcceptedAlgorithms::any();
    let error = validator.validate_v2(&vp, &options).await.unwrap_err();
    assert_eq!(
        error.credentials.keys().copied().collect::<Vec<_>>(),
        [1],
        "{error:?}"
    );
    assert!(
        matches!(
            &error.credentials[&1],
            ValidationError::SdJwt(error) if matches!(
                **error,
                SdJwtValidationError::DisallowedKeyBindingAlgorithm(ES256)
            )
        ),
        "{error:?}"
    );

    let result = validator
        .validate_v2(
            &vp,
            &base().with_accepted_algorithms_for_presentation_and_credentials([ES256, EdDSA]),
        )
        .await;
    assert!(result.is_ok(), "{result:?}");
}

// ---------------------------------------------------------------------------------------------
// `SdJwtCredentialValidator`
// ---------------------------------------------------------------------------------------------

fn key_binding() -> KeyBinding {
    KeyBinding::new(AUDIENCE, NONCE, now())
}

fn key_binding_options() -> KeyBindingOptions {
    KeyBindingOptions::new(AUDIENCE, NONCE).with_time(at_now())
}

fn sd_jwt_options() -> SdJwtValidationOptions {
    SdJwtValidationOptions::new().with_time(at_now())
}

/// An SD-JWT VC the issuer signs with EdDSA, bound to the holder's key by reference, so that a
/// verifier resolves it; presented with a key binding JWT the holder signs with ES256.
async fn sd_jwt_vc() -> SdJwtVc {
    let issuer = issuer();
    let holder = holder();
    SdJwtVcBuilder::new("https://credentials.example.com/identity_credential")
        .with_issuer(issuer.did.as_str())
        .with_kid(issuer.kid.as_str())
        .with_issued_at(issued_at())
        .with_expires_at(expires_at())
        .with_confirmation(Confirmation::kid(holder.kid.as_str()))
        .with_claim("given_name", "John")
        .conceal(["given_name"])
        .sign(&issuer.signer)
        .await
        .unwrap()
        .sign_key_binding(&key_binding(), &holder.signer)
        .await
        .unwrap()
}

/// The same for a VCDM 2.0 credential secured with SD-JWT.
async fn sd_jwt_credential_v2() -> SdJwtCredentialV2 {
    let issuer = issuer();
    let holder = holder();
    let credential = CredentialV2::new(
        &issuer.did,
        Subject::new(&holder.did).with_property("alumniOf", "Example University"),
    )
    .with_valid_from("2010-01-01T19:23:24Z".parse::<Timestamp>().unwrap());
    SdJwtCredentialV2Builder::new(credential)
        .with_kid(issuer.kid.as_str())
        .with_confirmation(Confirmation::kid(holder.kid.as_str()))
        .conceal(["credentialSubject", "alumniOf"])
        .sign(&issuer.signer)
        .await
        .unwrap()
        .sign_key_binding(&key_binding(), &holder.signer)
        .await
        .unwrap()
}

#[tokio::test]
async fn issuer_signed_jwt_is_held_to_the_list() {
    let (resolver, asked) = recording();
    let validator = SdJwtCredentialValidator::new(resolver, DefaultVerifier);
    let vc = sd_jwt_vc().await;
    let v2 = sd_jwt_credential_v2().await;
    for (accepted, accepts) in lists(EdDSA) {
        // The key binding JWT is signed with ES256 and has a list of its own: the list of
        // the issuer-signed JWT says nothing about it.
        let mut options = sd_jwt_options().with_key_binding(key_binding_options());
        options.accepted_algorithms = accepted.clone();
        let results = [
            (
                validator.validate(vc.sd_jwt(), &options).await.map(|_| ()),
                asked.take(),
            ),
            (
                validator
                    .validate_v2(v2.sd_jwt(), &options)
                    .await
                    .map(|_| ()),
                asked.take(),
            ),
        ];
        for (result, asked) in results {
            if accepts {
                assert!(result.is_ok(), "{accepted:?}: {result:?}");
                assert_eq!(asked, [KeyRole::Issuer, KeyRole::Subject]);
            } else {
                assert!(
                    matches!(
                        result,
                        Err(SdJwtValidationError::Validation(
                            ValidationError::DisallowedAlgorithm(EdDSA)
                        ))
                    ),
                    "{accepted:?}: {result:?}"
                );
                assert_eq!(asked, [], "{accepted:?}: no key is looked for");
            }
        }
    }

    let options = sd_jwt_options().with_accepted_algorithms([ES256, MlDsa65]);
    assert_eq!(
        options.accepted_algorithms,
        AcceptedAlgorithms::only([ES256, MlDsa65])
    );
}

#[tokio::test]
async fn key_binding_jwt_is_held_to_its_own_list() {
    let (resolver, asked) = recording();
    let validator = SdJwtCredentialValidator::new(resolver, DefaultVerifier);
    let vc = sd_jwt_vc().await;
    let v2 = sd_jwt_credential_v2().await;
    for (accepted, accepts) in lists(ES256) {
        let mut key_binding = key_binding_options();
        key_binding.accepted_algorithms = accepted.clone();
        // The issuer's list accepts its EdDSA and would refuse the holder's ES256, were it
        // applied to the key binding JWT.
        let options = sd_jwt_options()
            .with_accepted_algorithms([EdDSA])
            .with_key_binding(key_binding);
        let results = [
            (
                validator.validate(vc.sd_jwt(), &options).await.map(|_| ()),
                asked.take(),
            ),
            (
                validator
                    .validate_v2(v2.sd_jwt(), &options)
                    .await
                    .map(|_| ()),
                asked.take(),
            ),
        ];
        for (result, asked) in results {
            if accepts {
                assert!(result.is_ok(), "{accepted:?}: {result:?}");
                assert_eq!(asked, [KeyRole::Issuer, KeyRole::Subject]);
            } else {
                assert!(
                    matches!(
                        result,
                        Err(SdJwtValidationError::DisallowedKeyBindingAlgorithm(ES256))
                    ),
                    "{accepted:?}: {result:?}"
                );
                assert_eq!(
                    asked,
                    [KeyRole::Issuer],
                    "{accepted:?}: the holder's key is not looked for"
                );
            }
        }
    }

    let refusing = key_binding_options().with_accepted_algorithms([EdDSA]);
    assert_eq!(
        refusing.accepted_algorithms,
        AcceptedAlgorithms::only([EdDSA])
    );
    let error = validator
        .validate(vc.sd_jwt(), &sd_jwt_options().with_key_binding(refusing))
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "key binding JWT algorithm `ES256` is not accepted"
    );

    // A key binding JWT nobody asked for is not verified, so no list is applied to it.
    asked.take();
    let unasked = sd_jwt_options().with_accepted_algorithms([EdDSA]);
    assert!(validator.validate(vc.sd_jwt(), &unasked).await.is_ok());
    assert_eq!(asked.take(), [KeyRole::Issuer]);
}

/// An SD-JWT credential enveloped in a `vp+jwt` is held to the list of the credential options,
/// its key binding JWT to the list of the key binding options, the presentation to its own.
#[tokio::test]
async fn enveloped_sd_jwt_credential_is_held_to_the_credential_and_key_binding_lists() {
    let (resolver, asked) = recording();
    let validator = JwtPresentationValidator::new(resolver, DefaultVerifier);
    let credential = sd_jwt_credential_v2().await;
    let vp = present_v2([EnvelopedVc::from_sd_jwt(credential.sd_jwt())]).await;
    let options = |presentation: &[JwsAlgorithm], issuer: &[JwsAlgorithm], kb: &[JwsAlgorithm]| {
        presentation_options()
            .with_accepted_algorithms(presentation)
            .with_credentials(
                credential_options()
                    .with_status(StatusPolicy::SkipAll)
                    .with_accepted_algorithms(issuer),
            )
            .with_key_binding(key_binding_options().with_accepted_algorithms(kb))
    };

    let result = validator
        .validate_v2(&vp, &options(&[ES256], &[EdDSA], &[ES256]))
        .await;
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(
        asked.take(),
        [KeyRole::Subject, KeyRole::Issuer, KeyRole::Subject]
    );

    let error = credential_error(
        validator
            .validate_v2(&vp, &options(&[ES256], &[ES256], &[ES256]))
            .await
            .unwrap_err(),
    );
    assert!(
        matches!(error, ValidationError::DisallowedAlgorithm(EdDSA)),
        "{error:?}"
    );
    assert_eq!(asked.take(), [KeyRole::Subject], "the holder's key only");

    let error = credential_error(
        validator
            .validate_v2(&vp, &options(&[ES256], &[EdDSA], &[EdDSA]))
            .await
            .unwrap_err(),
    );
    assert!(
        matches!(
            &error,
            ValidationError::SdJwt(error) if matches!(
                **error,
                SdJwtValidationError::DisallowedKeyBindingAlgorithm(ES256)
            )
        ),
        "{error:?}"
    );
    assert_eq!(asked.take(), [KeyRole::Subject, KeyRole::Issuer]);

    let error = presentation_error(
        validator
            .validate_v2(&vp, &options(&[], &[EdDSA], &[ES256]))
            .await
            .unwrap_err(),
    );
    assert!(
        matches!(error, ValidationError::DisallowedAlgorithm(ES256)),
        "{error:?}"
    );
    assert_eq!(asked.take(), []);
}

/// A credential without `cnf` names no holder key, and that is reported first: whether or not
/// the algorithm of its key binding JWT is accepted, the JWT is not looked at.
#[tokio::test]
async fn a_credential_without_cnf_reports_no_holder_key_before_the_key_binding_algorithm() {
    let (resolver, asked) = recording();
    let validator = SdJwtCredentialValidator::new(resolver, DefaultVerifier);
    let issuer = issuer();
    let unbound = SdJwtVcBuilder::new("https://credentials.example.com/identity_credential")
        .with_issuer(issuer.did.as_str())
        .with_kid(issuer.kid.as_str())
        .with_issued_at(issued_at())
        .with_expires_at(expires_at())
        .with_claim("given_name", "John")
        .sign(&issuer.signer)
        .await
        .unwrap()
        .sign_key_binding(&key_binding(), &holder().signer)
        .await
        .unwrap();
    for accepted in [
        AcceptedAlgorithms::any(),
        AcceptedAlgorithms::only([ES256]),
        AcceptedAlgorithms::only([EdDSA]),
        AcceptedAlgorithms::only([]),
    ] {
        let options = sd_jwt_options()
            .with_key_binding(key_binding_options().with_accepted_algorithms(accepted.clone()));
        let result = validator.validate(unbound.sd_jwt(), &options).await;
        assert!(
            matches!(
                result,
                Err(SdJwtValidationError::NoHolderKey(
                    identity_kit::resolver::KeyReferenceError::Missing
                ))
            ),
            "{accepted:?}: {result:?}"
        );
        assert_eq!(asked.take(), [KeyRole::Issuer], "{accepted:?}");
    }
}

/// The algorithm of an enveloped SD-JWT credential is refused on its issuer-signed JWT alone:
/// a disclosure that does not parse is not reached.
#[tokio::test]
async fn refused_algorithm_of_an_enveloped_sd_jwt_is_reported_before_its_disclosures_are_parsed() {
    let (resolver, asked) = recording();
    let validator = JwtPresentationValidator::new(resolver, DefaultVerifier);
    let compact = sd_jwt_credential_v2().await.sd_jwt().to_string();
    let (jwt, rest) = compact.split_once('~').unwrap();
    // Three zero bytes: base64url, but no JSON array.
    let malformed = EnvelopedVc::new(
        EnvelopedVc::SD_JWT_MEDIA_TYPE,
        &format!("{jwt}~AAAA~{rest}"),
    )
    .unwrap();
    let vp = present_v2([malformed]).await;
    let options = |issuer: &[JwsAlgorithm]| {
        presentation_options().with_credentials(
            credential_options()
                .with_status(StatusPolicy::SkipAll)
                .with_accepted_algorithms(issuer),
        )
    };

    let error = credential_error(
        validator
            .validate_v2(&vp, &options(&[ES256]))
            .await
            .unwrap_err(),
    );
    assert!(
        matches!(error, ValidationError::DisallowedAlgorithm(EdDSA)),
        "{error:?}"
    );
    assert_eq!(asked.take(), [KeyRole::Subject], "the holder's key only");

    // Accepted, the issuer-signed JWT leads on to the disclosure, which does not parse.
    let error = credential_error(
        validator
            .validate_v2(&vp, &options(&[EdDSA]))
            .await
            .unwrap_err(),
    );
    assert!(
        !matches!(error, ValidationError::DisallowedAlgorithm(_)),
        "{error:?}"
    );
    assert!(error.to_string().contains("id"), "{error}");
    assert_eq!(asked.take(), [KeyRole::Subject]);
}

/// The issuer's algorithm is refused on the header of the issuer-signed JWT alone: before the
/// `typ` is looked at and the disclosures are processed, and for a parsed credential before
/// its `iss` is.
#[tokio::test]
async fn refused_issuer_algorithm_is_reported_before_the_sd_jwt_is_parsed() {
    let (resolver, asked) = recording();
    let validator = SdJwtCredentialValidator::new(resolver, DefaultVerifier);
    let vc = sd_jwt_vc().await;
    let v2 = sd_jwt_credential_v2().await;
    let restricted = sd_jwt_options().with_accepted_algorithms([ES256]);
    let refused = |result: Result<(), SdJwtValidationError>| {
        assert!(
            matches!(
                result,
                Err(SdJwtValidationError::Validation(
                    ValidationError::DisallowedAlgorithm(EdDSA)
                ))
            ),
            "{result:?}"
        );
    };

    // Each SD-JWT handed to the other profile, which does not parse it.
    let result = validator.validate(v2.sd_jwt(), &sd_jwt_options()).await;
    assert!(
        matches!(result, Err(SdJwtValidationError::Credential(_))),
        "{result:?}"
    );
    let result = validator.validate_v2(vc.sd_jwt(), &sd_jwt_options()).await;
    assert!(
        matches!(result, Err(SdJwtValidationError::CredentialV2(_))),
        "{result:?}"
    );
    refused(
        validator
            .validate(v2.sd_jwt(), &restricted)
            .await
            .map(|_| ()),
    );
    refused(
        validator
            .validate_v2(vc.sd_jwt(), &restricted)
            .await
            .map(|_| ()),
    );

    // A parsed credential without `iss`, which nothing but a certificate chain may be.
    let anonymous = SdJwtVcBuilder::new("https://credentials.example.com/identity_credential")
        .with_kid(issuer().kid.as_str())
        .with_issued_at(issued_at())
        .sign(&issuer().signer)
        .await
        .unwrap();
    let result = validator
        .validate_credential(anonymous.clone(), &sd_jwt_options())
        .await;
    assert!(
        matches!(
            result,
            Err(SdJwtValidationError::Validation(
                ValidationError::Credential(_)
            ))
        ),
        "{result:?}"
    );
    refused(
        validator
            .validate_credential(anonymous, &restricted)
            .await
            .map(|_| ()),
    );
    assert_eq!(asked.take(), []);

    // Enveloped in a presentation: an SD-JWT VC is no VCDM 2.0 credential, and under a list
    // that refuses its algorithm it is not parsed to find that out.
    let presentations =
        JwtPresentationValidator::new(common::fixtures::resolver(), DefaultVerifier);
    let vp = present_v2([EnvelopedVc::from_sd_jwt(vc.sd_jwt())]).await;
    let options = |accepted: AcceptedAlgorithms| {
        presentation_options().with_credentials(
            credential_options()
                .with_status(StatusPolicy::SkipAll)
                .with_accepted_algorithms(accepted),
        )
    };
    let error = credential_error(
        presentations
            .validate_v2(&vp, &options(AcceptedAlgorithms::any()))
            .await
            .unwrap_err(),
    );
    assert!(matches!(error, ValidationError::SdJwt(_)), "{error:?}");
    let error = credential_error(
        presentations
            .validate_v2(&vp, &options([ES256].into()))
            .await
            .unwrap_err(),
    );
    assert!(
        matches!(error, ValidationError::DisallowedAlgorithm(EdDSA)),
        "{error:?}"
    );
}

/// A Verifier's policy, key binding whenever the credential has `cnf`, holds the key binding
/// JWT to the list of the key binding options as well.
#[tokio::test]
async fn key_binding_required_by_cnf_is_held_to_its_list() {
    let (resolver, asked) = recording();
    let validator = SdJwtCredentialValidator::new(resolver, DefaultVerifier);
    let vc = sd_jwt_vc().await;
    let v2 = sd_jwt_credential_v2().await;
    let options = |accepted: JwsAlgorithm| {
        sd_jwt_options()
            .with_key_binding(key_binding_options().with_accepted_algorithms([accepted]))
            .with_key_binding_policy(KeyBindingPolicy::WhenCnf)
    };

    let results = [
        validator
            .validate_credential(vc.clone(), &options(EdDSA))
            .await
            .map(|_| ()),
        validator
            .validate_credential_v2(v2.clone(), &options(EdDSA))
            .await
            .map(|_| ()),
    ];
    for result in results {
        assert!(
            matches!(
                result,
                Err(SdJwtValidationError::DisallowedKeyBindingAlgorithm(ES256))
            ),
            "{result:?}"
        );
    }
    assert_eq!(asked.take(), [KeyRole::Issuer, KeyRole::Issuer]);

    assert!(
        validator
            .validate_credential(vc, &options(ES256))
            .await
            .is_ok()
    );
    assert!(
        validator
            .validate_credential_v2(v2, &options(ES256))
            .await
            .is_ok()
    );
}

// ---------------------------------------------------------------------------------------------
// Key references other than a DID URL
// ---------------------------------------------------------------------------------------------

/// A key by value in the `jwk` header: the list is asked before the key is taken.
#[tokio::test]
async fn credential_with_its_key_in_a_jwk_header_is_held_to_the_list() {
    let holder = holder();
    let (resolver, asked) = RecordingRoles::new(
        CompositeKeyResolver::new()
            .with(common::fixtures::resolver())
            .with(JwkResolver),
    );
    let validator = JwtCredentialValidator::new(resolver, DefaultVerifier);
    let mut header = JwsHeader::new(ES256).with_typ(CredentialV2::JWT_TYP);
    header.jwk = Some(holder.signer.public_jwk());
    let credential = CredentialV2::new(&holder.did, Subject::new(&holder.did))
        .with_valid_from("2010-01-01T19:23:24Z".parse::<Timestamp>().unwrap());
    let jwt = Jwt::sign(&header, &credential.to_jwt_claims(), &holder.signer)
        .await
        .unwrap();
    for (accepted, accepts) in lists(ES256) {
        let options = credential_options().with_accepted_algorithms(accepted.clone());
        let result = validator.validate_v2(&jwt, &options).await;
        if accepts {
            assert!(result.unwrap().header.jwk.is_some());
            assert_eq!(asked.take(), [KeyRole::Issuer], "{accepted:?}");
        } else {
            assert!(
                matches!(result, Err(ValidationError::DisallowedAlgorithm(ES256))),
                "{accepted:?}: {result:?}"
            );
            assert_eq!(asked.take(), [], "{accepted:?}: no key is looked for");
        }
    }
}

/// A `kid` into the key set of an HTTPS issuer: under a list that refuses the algorithm, the
/// issuer's metadata is not fetched.
#[cfg(feature = "jwks")]
#[tokio::test]
async fn credential_of_an_https_issuer_is_held_to_the_list() {
    use identity_kit::resolver::JwksResolver;

    use crate::common::http::Web;

    const ISSUER: &str = "https://issuer.example";
    let signer = common::Es256Signer::rfc7515_a3().with_kid("2026-1");
    let mut key = serde_json::to_value(signer.public_jwk()).unwrap();
    key["kid"] = "2026-1".into();
    let web = Web::default().serve_json(
        "https://issuer.example/.well-known/jwt-vc-issuer",
        serde_json::json!({ "issuer": ISSUER, "jwks": { "keys": [key] } }),
    );
    let (resolver, asked) = RecordingRoles::new(JwksResolver::new(web));
    let validator = SdJwtCredentialValidator::new(resolver, DefaultVerifier);
    let credential = SdJwtVcBuilder::new("https://credentials.example.com/identity_credential")
        .with_issuer(ISSUER)
        .with_issued_at(issued_at())
        .with_claim("given_name", "John")
        .conceal(["given_name"])
        .sign(&signer)
        .await
        .unwrap();
    for (accepted, accepts) in lists(ES256) {
        let options = sd_jwt_options().with_accepted_algorithms(accepted.clone());
        let result = validator.validate(credential.sd_jwt(), &options).await;
        if accepts {
            let validated = result.unwrap();
            assert!(matches!(validated.issuer_key, KeyReference::Jwks { .. }));
            assert_eq!(asked.take(), [KeyRole::Issuer], "{accepted:?}");
        } else {
            assert!(
                matches!(
                    result,
                    Err(SdJwtValidationError::Validation(
                        ValidationError::DisallowedAlgorithm(ES256)
                    ))
                ),
                "{accepted:?}: {result:?}"
            );
            assert_eq!(asked.take(), [], "{accepted:?}: no key is looked for");
        }
    }
}

/// An `x5c` certificate chain. The list governs the `alg` of the token and not the algorithms
/// the certificates of the chain are signed in, which are the resolver's.
#[cfg(feature = "x509")]
mod x5c {
    use identity_kit::jose::CertifiedSigner;
    use identity_kit::resolver::X509Resolver;

    use super::*;
    use crate::common::{Ed25519Signer, Es256Signer};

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

    /// `id-Ed25519` (RFC 8410), as a signature algorithm and as the algorithm of a key.
    const ED25519: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];

    /// A version 3 certificate for `subject_key` (a `SubjectPublicKeyInfo`), valid from 2020
    /// to 2049 and signed by `issuer_key` with Ed25519: a CA certificate when `ca`.
    fn certificate(
        serial: u8,
        issuer: &str,
        subject: &str,
        subject_key: &[u8],
        ca: bool,
        issuer_key: &ed25519_dalek::SigningKey,
    ) -> Vec<u8> {
        use ed25519_dalek::Signer as _;
        let validity = sequence(&[&tlv(0x17, b"200101000000Z"), &tlv(0x17, b"491231235959Z")]);
        let mut parts = vec![
            // `[0] EXPLICIT INTEGER 2`: version 3.
            vec![0xa0, 0x03, 0x02, 0x01, 0x02],
            tlv(0x02, &[serial]),
            ED25519.to_vec(),
            name(issuer),
            validity,
            name(subject),
            subject_key.to_vec(),
        ];
        if ca {
            // `basicConstraints`, critical: `cA` is true.
            let basic_constraints = sequence(&[
                &[0x06, 0x03, 0x55, 0x1d, 0x13],
                &[0x01, 0x01, 0xff],
                &tlv(0x04, &sequence(&[&[0x01, 0x01, 0xff]])),
            ]);
            parts.push(tlv(0xa3, &sequence(&[&basic_constraints])));
        }
        let parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        let tbs = sequence(&parts);
        let signature = issuer_key.sign(&tbs).to_bytes();
        sequence(&[&tbs, ED25519, &bit_string(&signature)])
    }

    /// The RFC 7515 A.3 key certified by a root with the RFC 8037 key: the leaf's key signs
    /// ES256, and both certificates are signed with Ed25519.
    fn chain() -> (Vec<u8>, Vec<u8>) {
        let root_key = Ed25519Signer::rfc8037().key;
        let root_spki = sequence(&[ED25519, &bit_string(root_key.verifying_key().as_bytes())]);
        let root = certificate(
            1,
            "Example Root",
            "Example Root",
            &root_spki,
            true,
            &root_key,
        );
        let leaf_key = Es256Signer::rfc7515_a3().key;
        let point = leaf_key.verifying_key().to_sec1_point(false);
        let leaf_spki = sequence(&[
            // `id-ecPublicKey` with the curve `prime256v1`.
            &sequence(&[
                &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01],
                &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
            ]),
            &bit_string(point.as_bytes()),
        ]);
        let leaf = certificate(
            2,
            "Example Root",
            "Example Issuer",
            &leaf_spki,
            false,
            &root_key,
        );
        (root, leaf)
    }

    #[tokio::test]
    async fn the_list_does_not_govern_the_signatures_of_the_certificates() {
        let (root, leaf) = chain();
        let signer = CertifiedSigner::new(Es256Signer::rfc7515_a3(), vec![leaf]);
        let credential = SdJwtVcBuilder::new("https://credentials.example.com/identity_credential")
            .with_issued_at(issued_at())
            .with_claim("given_name", "Erika")
            .conceal(["given_name"])
            .sign(&signer)
            .await
            .unwrap();
        let (resolver, asked) = RecordingRoles::new(X509Resolver::new([root]).unwrap());
        let validator = SdJwtCredentialValidator::new(resolver, DefaultVerifier);

        // ES256 alone is accepted: the Ed25519 signatures of the chain are not the token's.
        let options = sd_jwt_options().with_accepted_algorithms([ES256]);
        let validated = validator
            .validate(credential.sd_jwt(), &options)
            .await
            .unwrap();
        assert!(matches!(validated.issuer_key, KeyReference::X509Chain(_)));
        assert_eq!(asked.take(), [KeyRole::Issuer]);

        // And a list of the chain's algorithm does not accept the token: it is refused before
        // the chain is looked at.
        let options = sd_jwt_options().with_accepted_algorithms([EdDSA]);
        let result = validator.validate(credential.sd_jwt(), &options).await;
        assert!(
            matches!(
                result,
                Err(SdJwtValidationError::Validation(
                    ValidationError::DisallowedAlgorithm(ES256)
                ))
            ),
            "{result:?}"
        );
        assert_eq!(asked.take(), []);
    }
}

// ---------------------------------------------------------------------------------------------
// Tokens signed in the other algorithms
// ---------------------------------------------------------------------------------------------

/// An issuer with a key of each algorithm the build signs in, in a DID document of its own,
/// held to the lists.
mod other_algorithms {
    use identity_kit::did::DidDocument;
    use identity_kit::jose::{Jwk, Signer};
    use identity_kit::resolver::DocumentKeyResolver;

    use super::*;

    const ISSUER: &str = "did:web:issuer.example";
    const KID: &str = "did:web:issuer.example#key";

    /// A `vc+jwt` the issuer signs with `signer`, whose key is `key`, walked through the lists
    /// of the algorithm of `signer`.
    async fn credential_is_held_to_the_list(signer: &dyn Signer, key: &Jwk) {
        let alg = signer.alg();
        let document: DidDocument = serde_json::from_value(serde_json::json!({
            "id": ISSUER,
            "verificationMethod": [{
                "id": KID, "type": "JsonWebKey", "controller": ISSUER, "publicKeyJwk": key
            }],
            "assertionMethod": [KID]
        }))
        .unwrap();
        let header = JwsHeader::new(alg)
            .with_typ(CredentialV2::JWT_TYP)
            .with_kid(KID);
        let credential =
            CredentialV2::new(Uri::parse(ISSUER).unwrap(), Subject::new(&holder().did))
                .with_valid_from("2010-01-01T19:23:24Z".parse::<Timestamp>().unwrap());
        let jwt = Jwt::sign(&header, &credential.to_jwt_claims(), signer)
            .await
            .unwrap();

        let (resolver, asked) = RecordingRoles::new(DocumentKeyResolver::new(document));
        let validator = JwtCredentialValidator::new(resolver, DefaultVerifier);
        for (accepted, accepts) in lists(alg) {
            let options = credential_options().with_accepted_algorithms(accepted.clone());
            let result = validator.validate_v2(&jwt, &options).await;
            if accepts {
                assert_eq!(result.unwrap().header.alg, alg, "{alg} under {accepted:?}");
                assert_eq!(asked.take(), [KeyRole::Issuer], "{alg} under {accepted:?}");
            } else {
                assert!(
                    matches!(
                        result,
                        Err(ValidationError::DisallowedAlgorithm(found)) if found == alg
                    ),
                    "{alg} under {accepted:?}: {result:?}"
                );
                assert_eq!(asked.take(), [], "{alg} under {accepted:?}");
            }
        }
    }

    /// A key of `key_type` for `alg`, generated in a key store.
    #[cfg(feature = "in-memory")]
    async fn generated(key_type: identity_kit::jose::KeyType, alg: JwsAlgorithm) {
        use std::sync::Arc;

        use identity_kit::keys::{InMemoryKeyStore, KeySigner, KeySpec, KeyStore};

        let store = Arc::new(InMemoryKeyStore::with_seed([7; 32]));
        let key = store.generate(KeySpec::new(key_type, alg)).await.unwrap();
        let signer = KeySigner::new(Arc::clone(&store), key, alg).await.unwrap();
        let key = signer.public_jwk().clone();
        credential_is_held_to_the_list(&signer, &key).await;
    }

    #[cfg(all(feature = "in-memory", feature = "ml-dsa"))]
    #[tokio::test]
    async fn ml_dsa() {
        for alg in [JwsAlgorithm::MlDsa44, MlDsa65, JwsAlgorithm::MlDsa87] {
            generated(identity_kit::jose::KeyType::Akp, alg).await;
        }
    }

    #[cfg(all(feature = "in-memory", feature = "secp256k1"))]
    #[tokio::test]
    async fn es256k() {
        generated(identity_kit::jose::KeyType::Secp256k1, JwsAlgorithm::ES256K).await;
    }

    /// The RFC 7515 Appendix A.2 key, signing through `jsonwebtoken`: no key store of this
    /// crate generates an RSA key.
    #[cfg(feature = "rsa")]
    mod rsa {
        use identity_kit::jose::SignError;

        use super::*;

        const N: &str = "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ";
        const D: &str = "Eq5xpGnNCivDflJsRQBXHx1hdR1k6Ulwe2JZD50LpXyWPEAeP88vLNO97IjlA7_GQ5sLKMgvfTeXZx9SE-7YwVol2NXOoAJe46sui395IW_GO-pWJ1O0BkTGoVEn2bKVRUCgu-GjBVaYLU6f3l9kJfFNS3E0QbVdxzubSu3Mkqzjkn439X0M_V51gfpRLI9JYanrC4D4qAdGcopV_0ZHHzQlBjudU2QvXt4ehNYTCBr6XCLQUShb1juUO1ZdiYoFaFQT5Tw8bGUl_x_jTj3ccPDVZFD9pIuhLhBOneufuBiB4cS98l2SR_RQyGWSeWjnczT0QU91p1DhOVRuOopznQ";
        const P: &str = "4BzEEOtIpmVdVEZNCqS7baC4crd0pqnRH_5IB3jw3bcxGn6QLvnEtfdUdiYrqBdss1l58BQ3KhooKeQTa9AB0Hw_Py5PJdTJNPY8cQn7ouZ2KKDcmnPGBY5t7yLc1QlQ5xHdwW1VhvKn-nXqhJTBgIPgtldC-KDV5z-y2XDwGUc";
        const Q: &str = "uQPEfgmVtjL0Uyyx88GZFF1fOunH3-7cepKmtH4pxhtCoHqpWmT8YAmZxaewHgHAjLYsp1ZSe7zFYHj7C6ul7TjeLQeZD_YwD66t62wDmpe_HlB-TnBA-njbglfIsRLtXlnDzQkv5dTltRJ11BKBBypeeF6689rjcJIDEz9RWdc";
        const DP: &str = "BwKfV3Akq5_MFZDFZCnW-wzl-CCo83WoZvnLQwCTeDv8uzluRSnm71I3QCLdhrqE2e9YkxvuxdBfpT_PI7Yz-FOKnu1R6HsJeDCjn12Sk3vmAktV2zb34MCdy7cpdTh_YVr7tss2u6vneTwrA86rZtu5Mbr1C1XsmvkxHQAdYo0";
        const DQ: &str = "h_96-mK1R_7glhsum81dZxjTnYynPbZpHziZjeeHcXYsXaaMwkOlODsWa7I9xXDoRwbKgB719rrmI2oKr6N3Do9U0ajaHF-NKJnwgjMd2w9cjz3_-kyNlxAr2v4IKhGNpmM5iIgOS1VZnOZ68m6_pbLBSp3nssTdlqvd0tIiTHU";
        const QI: &str = "IYd7DHOhrWvxkwPQsRM2tOgrjbcrfvtQJipd-DlcxyVuuM9sQLdgjVk2oy26F0EmpScGLq2MowX7fhd_QJQ3ydy5cY7YIBi87w93IKLEdfnbJtoOPLUW0ITrJReOgo1cq9SbsxYawBgfp_gh6A5603k2-ZQwVK0JKSHuLFkuQ3U";

        /// PKCS#1 `RSAPrivateKey` (RFC 8017 Appendix A.1.2) of the key.
        fn pkcs1_der() -> Vec<u8> {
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
            fn integer(big_endian: &[u8]) -> Vec<u8> {
                let sign = if big_endian[0] & 0x80 == 0 {
                    &[][..]
                } else {
                    &[0][..]
                };
                tlv(0x02, &[sign, big_endian].concat())
            }
            let mut body = integer(&[0]);
            for member in [N, "AQAB", D, P, Q, DP, DQ, QI] {
                body.extend(integer(&common::decode(member)));
            }
            tlv(0x30, &body)
        }

        struct RsaSigner(JwsAlgorithm);

        #[async_trait::async_trait]
        impl Signer for RsaSigner {
            fn alg(&self) -> JwsAlgorithm {
                self.0
            }

            fn kid(&self) -> Option<&str> {
                Some(KID)
            }

            async fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignError> {
                let key = jsonwebtoken::EncodingKey::from_rsa_der(&pkcs1_der());
                let alg = jsonwebtoken::Algorithm::try_from(self.0).map_err(SignError::new)?;
                let signature =
                    jsonwebtoken::crypto::sign(signing_input, &key, alg).map_err(SignError::new)?;
                Ok(common::decode(&signature))
            }
        }

        #[tokio::test]
        async fn rs256_and_ps256() {
            let key: Jwk =
                serde_json::from_value(serde_json::json!({ "kty": "RSA", "n": N, "e": "AQAB" }))
                    .unwrap();
            for alg in [JwsAlgorithm::RS256, JwsAlgorithm::PS256] {
                credential_is_held_to_the_list(&RsaSigner(alg), &key).await;
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// `StatusListCheck`
// ---------------------------------------------------------------------------------------------

#[cfg(feature = "did-web")]
mod status_list_check {
    use identity_kit::status_list::{
        Status, StatusList, StatusListCheck, StatusListRef, StatusListToken,
    };
    use identity_kit::vc::validation::{CredentialStatus, StatusCheck, StatusError};

    use super::*;
    use crate::common::Ed25519Signer;
    use crate::common::http::Web;

    const LIST_URI: &str = "https://example.com/statuslists/1";

    #[tokio::test]
    async fn status_list_token_is_held_to_the_list_of_the_check() {
        let issuer = issuer();
        let token = StatusListToken::new(LIST_URI, issued_at(), StatusList::new(1, 8).unwrap())
            .with_expires_at(expires_at())
            .sign(&Ed25519Signer::rfc8037().with_kid(issuer.kid.as_str()))
            .await
            .unwrap();
        let status = Status::status_list(StatusListRef::new(LIST_URI, 0));

        for (accepted, accepts) in lists(EdDSA) {
            let (resolver, asked) = recording();
            let web = Web::default().serving(LIST_URI, 200, token.as_str());
            let check = StatusListCheck::new(web, resolver, DefaultVerifier);
            // No list unless one is given.
            assert_eq!(check.accepted_algorithms(), &AcceptedAlgorithms::any());
            let check = check.with_accepted_algorithms(accepted.clone());
            assert_eq!(check.accepted_algorithms(), &accepted);
            let result = check
                .check(CredentialStatus::StatusClaim(&status), at_now())
                .await;
            if accepts {
                assert!(result.is_ok(), "{accepted:?}: {result:?}");
                assert_eq!(asked.take(), [KeyRole::Issuer]);
            } else {
                assert!(
                    matches!(
                        &result,
                        Err(StatusError::DisallowedAlgorithm { uri, algorithm: EdDSA })
                            if uri == LIST_URI
                    ),
                    "{accepted:?}: {result:?}"
                );
                assert_eq!(
                    result.unwrap_err().to_string(),
                    format!("status list {LIST_URI} is signed with `EdDSA`, which is not accepted")
                );
                assert_eq!(asked.take(), [], "{accepted:?}: no key is looked for");
            }
        }
    }

    #[test]
    fn the_list_of_the_check_is_replaced_and_shown() {
        let check = StatusListCheck::new(Web::default(), resolver(), DefaultVerifier)
            .with_accepted_algorithms([ES256])
            .with_accepted_algorithms([EdDSA]);
        assert_eq!(
            check.accepted_algorithms(),
            &AcceptedAlgorithms::only([EdDSA])
        );
        assert!(
            format!("{check:?}").contains("accepted_algorithms: AcceptedAlgorithms("),
            "{check:?}"
        );
        let check = check.with_accepted_algorithms(AcceptedAlgorithms::any());
        assert_eq!(check.accepted_algorithms(), &AcceptedAlgorithms::any());
    }

    /// The list of the credential options does not reach the status list token: a validator
    /// that accepts ES256 credentials only still takes an EdDSA status list token, unless its
    /// check has a list of its own.
    #[tokio::test]
    async fn the_list_of_the_credential_is_not_the_list_of_the_check() {
        let issuer = issuer();
        let holder = holder();
        let token = StatusListToken::new(LIST_URI, issued_at(), StatusList::new(1, 8).unwrap())
            .with_expires_at(expires_at())
            .sign(&Ed25519Signer::rfc8037().with_kid(issuer.kid.as_str()))
            .await
            .unwrap();
        // An ES256 credential the holder issues about itself, with a `status` claim.
        let header = JwsHeader::new(ES256)
            .with_typ(CredentialV2::JWT_TYP)
            .with_kid(holder.kid.as_str());
        let credential = CredentialV2::new(&holder.did, Subject::new(&holder.did))
            .with_valid_from("2010-01-01T19:23:24Z".parse::<Timestamp>().unwrap());
        let claims = credential.to_jwt_claims().with_claim(
            "status",
            serde_json::to_value(Status::status_list(StatusListRef::new(LIST_URI, 0))).unwrap(),
        );
        let jwt = Jwt::sign(&header, &claims, &holder.signer).await.unwrap();
        let options = credential_options().with_accepted_algorithms([ES256]);

        let (status_resolver, asked) = recording();
        let web = Web::default().serving(LIST_URI, 200, token.as_str());
        let validator = JwtCredentialValidator::new(resolver(), DefaultVerifier)
            .with_status_check(StatusListCheck::new(web, status_resolver, DefaultVerifier));
        let result = validator.validate_v2(&jwt, &options).await;
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(asked.take(), [KeyRole::Issuer], "the Status Issuer's key");

        let (status_resolver, asked) = recording();
        let web = Web::default().serving(LIST_URI, 200, token.as_str());
        let validator = JwtCredentialValidator::new(resolver(), DefaultVerifier).with_status_check(
            StatusListCheck::new(web, status_resolver, DefaultVerifier)
                .with_accepted_algorithms([ES256]),
        );
        let result = validator.validate_v2(&jwt, &options).await;
        assert!(
            matches!(
                result,
                Err(ValidationError::Status(StatusError::DisallowedAlgorithm {
                    algorithm: EdDSA,
                    ..
                }))
            ),
            "{result:?}"
        );
        assert_eq!(asked.take(), []);
    }

    /// A token in a refused algorithm is refused on its header: its payload, with the
    /// compressed list, is not decoded to find anything else wrong with it.
    #[tokio::test]
    async fn refused_algorithm_is_reported_before_the_list_is_decoded() {
        let header = format!(
            r#"{{"alg":"EdDSA","typ":"statuslist+jwt","kid":"{}"}}"#,
            issuer().kid
        );
        // `lst` is not a compressed list.
        let payload = serde_json::json!({
            "sub": LIST_URI,
            "iat": 1_683_000_000,
            "status_list": { "bits": 1, "lst": "AAAA" }
        });
        let token = sign_raw(&header, &serde_json::to_vec(&payload).unwrap());
        let status = Status::status_list(StatusListRef::new(LIST_URI, 0));
        let check = |accepted: AcceptedAlgorithms| {
            let (resolver, asked) = recording();
            let web = Web::default().serving(LIST_URI, 200, token.as_str());
            let check = StatusListCheck::new(web, resolver, DefaultVerifier)
                .with_accepted_algorithms(accepted);
            (check, asked)
        };

        let (unrestricted, asked) = check(AcceptedAlgorithms::any());
        let result = unrestricted
            .check(CredentialStatus::StatusClaim(&status), at_now())
            .await;
        assert!(
            matches!(result, Err(StatusError::InvalidList { .. })),
            "{result:?}"
        );
        assert_eq!(asked.take(), []);

        let (restricted, asked) = check([ES256].into());
        let result = restricted
            .check(CredentialStatus::StatusClaim(&status), at_now())
            .await;
        assert!(
            matches!(
                result,
                Err(StatusError::DisallowedAlgorithm {
                    algorithm: EdDSA,
                    ..
                })
            ),
            "{result:?}"
        );
        assert_eq!(asked.take(), []);
    }

    /// The check's list is its own: a credential in an accepted algorithm fails on a status
    /// list token in another.
    #[tokio::test]
    async fn the_list_of_the_check_is_not_the_list_of_the_credential() {
        let issuer = issuer();
        let token = StatusListToken::new(LIST_URI, issued_at(), StatusList::new(1, 8).unwrap())
            .with_expires_at(expires_at())
            .sign(&Ed25519Signer::rfc8037().with_kid(issuer.kid.as_str()))
            .await
            .unwrap();
        let credential = SdJwtVcBuilder::new("https://credentials.example.com/identity_credential")
            .with_issuer(issuer.did.as_str())
            .with_kid(issuer.kid.as_str())
            .with_issued_at(issued_at())
            .with_expires_at(expires_at())
            .with_status(Status::status_list(StatusListRef::new(LIST_URI, 0)))
            .sign(&issuer.signer)
            .await
            .unwrap();
        let validator = |check_accepts: JwsAlgorithm| {
            let web = Web::default().serving(LIST_URI, 200, token.as_str());
            SdJwtCredentialValidator::new(resolver(), DefaultVerifier).with_status_check(
                StatusListCheck::new(web, resolver(), DefaultVerifier)
                    .with_accepted_algorithms([check_accepts]),
            )
        };
        let options = sd_jwt_options().with_accepted_algorithms([EdDSA]);

        let result = validator(EdDSA)
            .validate(credential.sd_jwt(), &options)
            .await;
        assert!(result.is_ok(), "{result:?}");
        let result = validator(ES256)
            .validate(credential.sd_jwt(), &options)
            .await;
        assert!(
            matches!(
                result,
                Err(SdJwtValidationError::Validation(ValidationError::Status(
                    StatusError::DisallowedAlgorithm {
                        algorithm: EdDSA,
                        ..
                    }
                )))
            ),
            "{result:?}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// `LinkedVpValidator` and `DomainLinkageValidator`, which validate through the validators above
// ---------------------------------------------------------------------------------------------

#[cfg(feature = "linked-vp")]
mod linked_vp {
    use identity_kit::linked_vp::{
        LinkedPresentationBuilder, LinkedPresentationV2Builder, LinkedVpError,
        LinkedVpValidationOptions, LinkedVpValidator,
    };

    use super::*;

    /// The issuer links a presentation of a credential it issued about itself, both signed
    /// with EdDSA.
    #[tokio::test]
    async fn linked_presentation_is_held_to_the_list() {
        let holder = issuer();
        let credential = Credential::new(&holder.did, issued_at(), Subject::new(&holder.did));
        let header = JwsHeader::new(EdDSA)
            .with_typ("JWT")
            .with_kid(holder.kid.as_str());
        let credential = Jwt::sign(
            &header,
            &credential.to_jwt_claims().unwrap(),
            &holder.signer,
        )
        .await
        .unwrap();
        let jwt = LinkedPresentationBuilder::new(holder.did.clone())
            .with_issued_at(issued_at())
            .with_credential(credential)
            .sign(&holder.kid, &holder.signer)
            .await
            .unwrap();

        let (resolver, asked) = recording();
        let validator = LinkedVpValidator::new(resolver, DefaultVerifier);
        let base = || {
            LinkedVpValidationOptions::new()
                .with_time(at_now())
                .with_credentials(credential_options())
        };
        assert_eq!(base().accepted_algorithms, AcceptedAlgorithms::any());
        assert_eq!(
            base()
                .with_accepted_algorithms([ES256])
                .presentation_options()
                .accepted_algorithms,
            AcceptedAlgorithms::only([ES256])
        );

        for (accepted, accepts) in lists(EdDSA) {
            let mut options = base();
            options.accepted_algorithms = accepted.clone();
            let result = validator.validate(&jwt, &holder.did, &options).await;
            if accepts {
                assert!(result.is_ok(), "{accepted:?}: {result:?}");
                assert_eq!(asked.take(), [KeyRole::Subject, KeyRole::Issuer]);
            } else {
                assert!(
                    matches!(
                        &result,
                        Err(LinkedVpError::Presentation(PresentationValidationError {
                            presentation: Some(error),
                            ..
                        })) if matches!(**error, ValidationError::DisallowedAlgorithm(EdDSA))
                    ),
                    "{accepted:?}: {result:?}"
                );
                assert_eq!(asked.take(), [], "{accepted:?}: no key is looked for");
            }
        }

        // The credential is held to the list of the credential options.
        let options =
            base().with_credentials(credential_options().with_accepted_algorithms([ES256]));
        let error = match validator.validate(&jwt, &holder.did, &options).await {
            Err(LinkedVpError::Presentation(error)) => credential_error(error),
            other => panic!("expected a credential to fail, got {other:?}"),
        };
        assert!(
            matches!(error, ValidationError::DisallowedAlgorithm(EdDSA)),
            "{error:?}"
        );
        assert_eq!(asked.take(), [KeyRole::Subject]);
    }

    /// The list of the options governs the presentation JWT alone; one builder sets it on the
    /// credentials too.
    #[test]
    fn the_list_of_a_linked_presentation_is_not_the_list_of_its_credentials() {
        let any = AcceptedAlgorithms::any();
        let listed = AcceptedAlgorithms::only([ES256]);
        let options = LinkedVpValidationOptions::new().with_accepted_algorithms([EdDSA]);
        let options = options.with_accepted_algorithms([ES256]);
        assert_eq!(
            options.accepted_algorithms, listed,
            "replaced, not added to"
        );
        assert_eq!(options.credentials.accepted_algorithms, any);
        let presentation = options.presentation_options();
        assert_eq!(presentation.accepted_algorithms, listed);
        assert_eq!(presentation.credentials.accepted_algorithms, any);

        // The credentials' own list is handed on as it is.
        let options = options
            .with_credentials(credential_options().with_accepted_algorithms([EdDSA, MlDsa65]));
        let presentation = options.presentation_options();
        assert_eq!(presentation.accepted_algorithms, listed);
        assert_eq!(
            presentation.credentials.accepted_algorithms,
            AcceptedAlgorithms::only([EdDSA, MlDsa65])
        );

        // One list for both.
        let options = options.with_accepted_algorithms_for_presentation_and_credentials([EdDSA]);
        let replaced = AcceptedAlgorithms::only([EdDSA]);
        assert_eq!(options.accepted_algorithms, replaced);
        assert_eq!(options.credentials.accepted_algorithms, replaced);
        let presentation = options.presentation_options();
        assert_eq!(presentation.accepted_algorithms, replaced);
        assert_eq!(presentation.credentials.accepted_algorithms, replaced);
        let options = options.with_accepted_algorithms(AcceptedAlgorithms::any());
        assert_eq!(options.accepted_algorithms, any);
        assert_eq!(options.credentials.accepted_algorithms, replaced);
    }

    /// The VCDM 2.0 form, by `validate_v2` and by `validate_any`, which picks the form.
    #[tokio::test]
    async fn linked_presentation_v2_is_held_to_the_lists() {
        let holder = issuer();
        let header = JwsHeader::new(EdDSA)
            .with_typ(CredentialV2::JWT_TYP)
            .with_kid(holder.kid.as_str());
        let credential = CredentialV2::new(&holder.did, Subject::new(&holder.did))
            .with_valid_from("2010-01-01T19:23:24Z".parse::<Timestamp>().unwrap());
        let credential = Jwt::sign(&header, &credential.to_jwt_claims(), &holder.signer)
            .await
            .unwrap();
        let jwt = LinkedPresentationV2Builder::new(holder.did.clone())
            .with_issued_at(issued_at())
            .with_credential(EnvelopedVc::from_jwt(&credential))
            .sign(&holder.kid, &holder.signer)
            .await
            .unwrap();
        let (resolver, asked) = recording();
        let validator = LinkedVpValidator::new(resolver, DefaultVerifier);
        let base = || {
            LinkedVpValidationOptions::new()
                .with_time(at_now())
                .with_credentials(credential_options())
        };

        for (accepted, accepts) in lists(EdDSA) {
            let options = base().with_accepted_algorithms(accepted.clone());
            let results = [
                (
                    validator
                        .validate_v2(&jwt, &holder.did, &options)
                        .await
                        .map(|_| ()),
                    asked.take(),
                ),
                (
                    validator
                        .validate_any(&jwt, &holder.did, &options)
                        .await
                        .map(|_| ()),
                    asked.take(),
                ),
            ];
            for (result, asked) in results {
                if accepts {
                    assert!(result.is_ok(), "{accepted:?}: {result:?}");
                    assert_eq!(asked, [KeyRole::Subject, KeyRole::Issuer]);
                } else {
                    assert!(
                        matches!(
                            &result,
                            Err(LinkedVpError::Presentation(PresentationValidationError {
                                presentation: Some(error),
                                ..
                            })) if matches!(**error, ValidationError::DisallowedAlgorithm(EdDSA))
                        ),
                        "{accepted:?}: {result:?}"
                    );
                    assert_eq!(asked, [], "{accepted:?}: no key is looked for");
                }
            }
        }

        // The credential is held to the list of the credential options, in either form.
        let options =
            base().with_credentials(credential_options().with_accepted_algorithms([ES256]));
        let results = [
            (
                validator
                    .validate_v2(&jwt, &holder.did, &options)
                    .await
                    .map(|_| ()),
                asked.take(),
            ),
            (
                validator
                    .validate_any(&jwt, &holder.did, &options)
                    .await
                    .map(|_| ()),
                asked.take(),
            ),
        ];
        for (result, asked) in results {
            let error = match result {
                Err(LinkedVpError::Presentation(error)) => credential_error(error),
                other => panic!("expected a credential to fail, got {other:?}"),
            };
            assert!(
                matches!(error, ValidationError::DisallowedAlgorithm(EdDSA)),
                "{error:?}"
            );
            assert_eq!(asked, [KeyRole::Subject]);
        }

        // The checks on the linking DID read the payload and come first: a presentation of
        // another DID in a refused algorithm is reported as of another DID.
        let other = super::holder().did;
        let result = validator
            .validate_any(&jwt, &other, &base().with_accepted_algorithms([ES256]))
            .await;
        assert!(
            matches!(result, Err(LinkedVpError::HolderMismatch { .. })),
            "{result:?}"
        );
        assert_eq!(asked.take(), []);
    }
}

#[cfg(feature = "domain-linkage")]
mod domain_linkage {
    use std::time::Duration;

    use identity_kit::domain_linkage::{
        DomainLinkageConfiguration, DomainLinkageCredentialBuilder, DomainLinkageError,
        DomainLinkageValidator,
    };
    use url::Url;

    use super::*;

    #[tokio::test]
    async fn domain_linkage_credential_is_held_to_the_list() {
        let controller = issuer();
        let origin = Url::parse("https://example.com").unwrap();
        let jwt = DomainLinkageCredentialBuilder::new(
            controller.did.clone(),
            &origin,
            now() - Duration::from_hours(24),
            now() + Duration::from_hours(24),
        )
        .unwrap()
        .sign(&controller.kid, &controller.signer)
        .await
        .unwrap();

        let (resolver, asked) = recording();
        let validator = DomainLinkageValidator::new(resolver, DefaultVerifier);
        for (accepted, accepts) in lists(EdDSA) {
            let mut options = credential_options();
            options.accepted_algorithms = accepted.clone();
            let result = validator.validate_credential(&jwt, &origin, &options).await;
            if accepts {
                assert!(result.is_ok(), "{accepted:?}: {result:?}");
                assert_eq!(asked.take(), [KeyRole::Issuer]);
            } else {
                assert!(
                    matches!(
                        result,
                        Err(DomainLinkageError::Validation(
                            ValidationError::DisallowedAlgorithm(EdDSA)
                        ))
                    ),
                    "{accepted:?}: {result:?}"
                );
                assert_eq!(asked.take(), [], "{accepted:?}: no key is looked for");
            }
        }

        // A configuration is validated entry by entry, each held to the list.
        let configuration = DomainLinkageConfiguration::new().with_credential(jwt.clone());
        let accepted = credential_options().with_accepted_algorithms([EdDSA]);
        let refused = credential_options().with_accepted_algorithms([ES256]);
        assert!(
            validator
                .validate_linkage(&configuration, &controller.did, &origin, &accepted)
                .await
                .is_ok()
        );
        assert!(
            validator
                .validate_configuration(&configuration, &origin, &accepted)
                .await
                .is_ok()
        );
        assert_eq!(asked.take(), [KeyRole::Issuer, KeyRole::Issuer]);
        let results = [
            validator
                .validate_linkage(&configuration, &controller.did, &origin, &refused)
                .await
                .map(|_| ()),
            validator
                .validate_configuration(&configuration, &origin, &refused)
                .await
                .map(|_| ()),
        ];
        for result in results {
            assert!(
                matches!(
                    &result,
                    Err(DomainLinkageError::NoValidCredential(errors)) if matches!(
                        errors.get(&0),
                        Some(DomainLinkageError::Validation(
                            ValidationError::DisallowedAlgorithm(EdDSA)
                        ))
                    )
                ),
                "{result:?}"
            );
        }
        assert_eq!(asked.take(), [], "no key is looked for");

        // The format checks read the payload and come first: a credential for another origin
        // in a refused algorithm is reported as for another origin.
        let elsewhere = Url::parse("https://other.example").unwrap();
        let result = validator
            .validate_credential(&jwt, &elsewhere, &refused)
            .await;
        assert!(
            matches!(result, Err(DomainLinkageError::OriginMismatch { .. })),
            "{result:?}"
        );
        assert_eq!(asked.take(), []);
    }
}
