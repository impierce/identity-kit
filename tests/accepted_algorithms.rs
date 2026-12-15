//! The accepted algorithms of every validator: a `did:key` issuer signs with EdDSA (the key of
//! RFC 8037 Appendix A.1), a `did:jwk` holder with ES256 (the key of RFC 7515 Appendix A.3).
//! Each validator accepts a signature in a listed algorithm, refuses one in another with its
//! own error before it looks for the key (a resolver records every key it is asked for), reads
//! an empty list as no algorithm at all, and accepts every algorithm when it has no list.
#![cfg(all(feature = "sd-jwt", feature = "did-key", feature = "did-jwk"))]
#![expect(deprecated, reason = "tests the deprecated VCDM 1.1 JWT profile too")]

mod common;

use identity_kit::did::{Did, Uri};
use identity_kit::jose::{AcceptedAlgorithms, DefaultVerifier, JwsAlgorithm, JwsHeader};
use identity_kit::resolver::{KeyRole, Resolver};
use identity_kit::sd_jwt_vc::validation::{KeyBindingOptions, SdJwtValidationOptions};
use identity_kit::sd_jwt_vc::{
    Confirmation, KeyBinding, SdJwtCredentialV2, SdJwtCredentialV2Builder,
    SdJwtCredentialValidator, SdJwtValidationError, SdJwtVc, SdJwtVcBuilder,
};
use identity_kit::vc::validation::{
    CredentialValidationOptions, JwtCredentialValidator, JwtPresentationValidator,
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
    let other = if alg == EdDSA { ES256 } else { EdDSA };
    vec![
        (AcceptedAlgorithms::any(), true),
        (AcceptedAlgorithms::only([alg]), true),
        (AcceptedAlgorithms::only([other, alg, MlDsa65]), true),
        (AcceptedAlgorithms::only([other]), false),
        (AcceptedAlgorithms::only([other, MlDsa65]), false),
        (AcceptedAlgorithms::only([]), false),
    ]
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
            .with_accepted_algorithms(presentation.iter().copied())
            .with_credentials(
                credential_options()
                    .with_status(StatusPolicy::SkipAll)
                    .with_accepted_algorithms(issuer.iter().copied()),
            )
            .with_key_binding(key_binding_options().with_accepted_algorithms(kb.iter().copied()))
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
            let mut check = StatusListCheck::new(web, resolver, DefaultVerifier);
            // No list unless one is given.
            if let Some(algorithms) = accepted.algorithms() {
                check = check.with_accepted_algorithms(algorithms.iter().copied());
            }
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
        LinkedPresentationBuilder, LinkedVpError, LinkedVpValidationOptions, LinkedVpValidator,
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
}

#[cfg(feature = "domain-linkage")]
mod domain_linkage {
    use std::time::Duration;

    use identity_kit::domain_linkage::{
        DomainLinkageCredentialBuilder, DomainLinkageError, DomainLinkageValidator,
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
    }
}
