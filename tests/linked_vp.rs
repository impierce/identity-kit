//! DIF Linked Verifiable Presentation v1.0.0 vectors: the example DID documents, the example
//! presentation JWT (verified with the key of the specification repository that signed it) and
//! the JSON-LD and top-level-payload variants; then presentations built, published, fetched and
//! validated over the RFC 8037 `did:key`, and every way one can fail.
#![cfg(all(feature = "linked-vp", feature = "did-key"))]
#![expect(
    deprecated,
    reason = "also tests the deprecated VCDM 1.1 form of linked presentations"
)]
#![expect(
    clippy::unreadable_literal,
    reason = "numbers are written as the specifications' examples write them"
)]
#![expect(
    clippy::needless_pass_by_value,
    reason = "helpers take `json!` values and results by value, so that calls read naturally"
)]

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};

use identity_kit::did::{
    Context, Did, DidDocument, DidUrl, ResolutionError, ResolutionErrorKind, ResolutionOptions,
    ResolutionResult, Service, ServiceEndpoint, Uri,
};
use identity_kit::jose::{DefaultVerifier, JwsAlgorithm, JwsHeader};
use identity_kit::linked_vp::{
    CONTEXT, CREDENTIAL_TYP, LinkedPresentation, LinkedPresentationBuilder,
    LinkedPresentationV2Builder, LinkedVpClient, LinkedVpError, LinkedVpValidationOptions,
    LinkedVpValidator, PRESENTATION_TYP, SERVICE_TYPE, decode, decode_v2, is_vcdm2, service,
    services,
};
use identity_kit::methods::{DidJwk, DidKey};
use identity_kit::resolver::{CompositeKeyResolver, DidResolver, JwkResolver, Resolver};
use identity_kit::vc::Timestamp;
use identity_kit::vc::validation::{
    CredentialValidationOptions, FailFast, JwtCredentialValidator, JwtPresentationValidator,
    KeyReference, PresentationValidationError, PresentationValidationOptions,
    SubjectHolderRelationship, TimeOptions, ValidationError, decode_presentation,
};
use identity_kit::vc::{
    Credential, CredentialError, CredentialV2, EnvelopedVc, Jwt, JwtClaims, Presentation,
    PresentationV2, Subject,
};
use serde_json::{Value, json};
use url::Url;

use common::Ed25519Signer;
use common::fixtures::{self, Party, now};
use common::http::Web;

const EXAMPLE_DID: &str = "did:example:123";
const EXAMPLE_KID: &str = "did:example:123#_Qq0UL2Fq651Q0Fjd6TvnYE-faHiOpRlPVQcY_-tA4A";
const EXAMPLE_URL: &str = "https://bar.example.com/verifiable-presentation.jsonld";
const IPFS_URL: &str = "ipfs://bafybeihkoviema7g3gxyt6la7vd5ho32ictqbilu3wnlo3rs7ewhnp7lly/verifiable-presentation.jwt";
const PUBLISHED_URL: &str = "https://holder.example/linked-vp.jwt";

fn vector(name: &str) -> &'static str {
    match name {
        "did_document" => include_str!("vectors/linked_vp/did_document.json"),
        "did_document_hashlinks" => include_str!("vectors/linked_vp/did_document_hashlinks.json"),
        "jwt" => include_str!("vectors/linked_vp/jwt.txt"),
        "header" => include_str!("vectors/linked_vp/header.json"),
        "credential_header" => include_str!("vectors/linked_vp/credential_header.json"),
        "json_ld" => include_str!("vectors/linked_vp/presentation.jsonld"),
        "flat_jwt" => include_str!("vectors/linked_vp/flat_jwt.txt"),
        "verification_method" => include_str!("vectors/linked_vp/verification_method.json"),
        _ => unreachable!(),
    }
}

fn json(name: &str) -> Value {
    serde_json::from_str(vector(name)).unwrap()
}

fn example_jwt() -> Jwt {
    vector("jwt").trim().parse().unwrap()
}

fn example_did() -> Did {
    Did::parse(EXAMPLE_DID).unwrap()
}

fn url(s: &str) -> Url {
    Url::parse(s).unwrap()
}

/// At [`now`], inside the validity of the example (2024-02-08 to 2029-02-08) and of the
/// presentations built here (2024-01-01 to 2026-01-01).
fn options() -> LinkedVpValidationOptions {
    LinkedVpValidationOptions::new()
        .with_time(TimeOptions::at(now()))
        .with_credentials(CredentialValidationOptions::new().with_time(TimeOptions::at(now())))
}

/// The example DID document as published, with its verification method replaced by
/// `verification_method` and listed under `relationships`. The published document lists its key
/// under no relationship, and the key it shows did not sign the example JWT (see
/// `published_example_key_does_not_verify`).
fn example_document(verification_method: Value, relationships: &[&str]) -> DidDocument {
    let mut document = json("did_document");
    document["verificationMethod"] = json!([verification_method]);
    for relationship in relationships {
        document[*relationship] = json!([EXAMPLE_KID]);
    }
    serde_json::from_value(document).unwrap()
}

/// The example document able to verify the example JWT.
fn verifiable_example_document() -> DidDocument {
    example_document(
        json("verification_method"),
        &["authentication", "assertionMethod"],
    )
}

/// A `did:example` resolver serving fixed documents, counting its calls.
struct Documents {
    documents: Vec<DidDocument>,
    calls: AtomicUsize,
}

impl Documents {
    fn new(documents: impl IntoIterator<Item = DidDocument>) -> Self {
        Self {
            documents: documents.into_iter().collect(),
            calls: AtomicUsize::new(0),
        }
    }
}

#[async_trait::async_trait]
impl DidResolver for Documents {
    fn method(&self) -> &'static str {
        "example"
    }

    async fn resolve(
        &self,
        did: &Did,
        _: &ResolutionOptions,
    ) -> Result<ResolutionResult, ResolutionError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.documents
            .iter()
            .find(|document| document.id == *did)
            .cloned()
            .map(ResolutionResult::new)
            .ok_or(ResolutionErrorKind::NotFound.into())
    }
}

fn resolver(documents: impl IntoIterator<Item = DidDocument>) -> Resolver {
    Resolver::builder()
        .with(DidKey::default())
        .with(Documents::new(documents))
        .build()
}

fn example_validator() -> LinkedVpValidator<Resolver> {
    LinkedVpValidator::from_presentation_validator(JwtPresentationValidator::new(
        resolver([verifiable_example_document()]),
        DefaultVerifier,
    ))
}

fn client(web: Web, validator: LinkedVpValidator<Resolver>) -> LinkedVpClient<Web, Resolver> {
    LinkedVpClient::new(web, validator)
}

fn presentation_error(error: LinkedVpError) -> ValidationError {
    match error {
        LinkedVpError::Presentation(PresentationValidationError {
            presentation: Some(error),
            ..
        }) => *error,
        other => panic!("expected an error of the presentation, got {other:?}"),
    }
}

fn credential_errors(error: LinkedVpError) -> Vec<(usize, ValidationError)> {
    match error {
        LinkedVpError::Presentation(PresentationValidationError {
            presentation: None,
            credentials,
            ..
        }) => credentials.into_iter().collect(),
        other => panic!("expected errors of credentials, got {other:?}"),
    }
}

// The specification's examples.

#[test]
fn example_did_document() {
    let document: DidDocument = serde_json::from_str(vector("did_document")).unwrap();
    assert_eq!(
        serde_json::to_value(&document).unwrap(),
        json("did_document")
    );
    assert!(document.context.as_ref().unwrap().contains(CONTEXT));
    let linked: Vec<_> = services(&document).map(Result::unwrap).collect();
    assert_eq!(linked.len(), 2);
    assert_eq!(linked[0].id().as_str(), "did:example:123#foo");
    assert!(matches!(
        &linked[0].service.service_endpoint,
        ServiceEndpoint::Set(set) if set.len() == 1
    ));
    assert_eq!(linked[0].urls, [url(EXAMPLE_URL)]);
    assert_eq!(linked[1].id().as_str(), "did:example:123#baz");
    assert!(matches!(
        &linked[1].service.service_endpoint,
        ServiceEndpoint::Uri(_)
    ));
    assert_eq!(linked[1].urls, [url(IPFS_URL)]);
}

#[test]
fn example_did_document_with_hashlinks() {
    let document: DidDocument = serde_json::from_str(vector("did_document_hashlinks")).unwrap();
    let urls: Vec<String> = services(&document)
        .flat_map(|service| service.unwrap().urls)
        .map(String::from)
        .collect();
    assert_eq!(
        urls,
        [
            "https://bar.example.com/verifiable-presentation.jsonld?hl=z3aq31uzgnZBuWNzUB",
            "ipfs://bafybeihkoviema7g3gxyt6la7vd5ho32ictqbilu3wnlo3rs7ewhnp7lly/verifiable-presentation.jwt?hl=z8guWNzUBnZBu3aq31",
        ]
    );
}

#[test]
fn example_jwt_decodes() {
    let decoded = decode(&example_jwt()).unwrap();
    assert_eq!(
        serde_json::to_value(&decoded.header).unwrap(),
        json("header")
    );
    assert_eq!(decoded.header.typ.as_deref(), Some(PRESENTATION_TYP[1]));
    assert_eq!(decoded.claims.iss.as_deref(), Some(EXAMPLE_DID));
    assert_eq!(decoded.claims.sub.as_deref(), Some(EXAMPLE_DID));
    assert_eq!(
        (decoded.claims.nbf, decoded.claims.iat, decoded.claims.exp),
        (Some(1707413926), Some(1707413926), Some(1865266726))
    );
    assert_eq!(decoded.holder().map(Uri::as_str), Some(EXAMPLE_DID));
    assert_eq!(
        decoded.presentation.id.as_ref().map(Uri::as_str),
        Some(EXAMPLE_URL)
    );
    assert!(decoded.claims.aud.is_none());
    assert!(!decoded.claims.additional.contains_key("nonce"));

    let [Ok(credential)] = decoded.credentials.as_slice() else {
        panic!("one credential");
    };
    assert_eq!(
        serde_json::to_value(&credential.header).unwrap(),
        json("credential_header")
    );
    assert_eq!(credential.header.typ.as_deref(), Some(CREDENTIAL_TYP[1]));
    assert_eq!(credential.credential.issuer.id().as_str(), EXAMPLE_DID);
    assert!(credential.credential.has_type("schema:Organization"));
    let subject = credential.credential.subject().unwrap();
    assert_eq!(subject.id.as_ref().map(Uri::as_str), Some(EXAMPLE_DID));
    assert_eq!(subject.properties["schema:legalName"], "Example LLC");

    // The plain VCDM 1.1 decoder holds the presentation to `typ: JWT`.
    assert!(matches!(
        decode_presentation(&example_jwt()),
        Err(ValidationError::UnexpectedTyp { expected: "JWT", found }) if found == PRESENTATION_TYP[1]
    ));
}

#[tokio::test]
async fn example_jwt_validates() {
    let decoded = example_validator()
        .validate(&example_jwt(), &example_did(), &options())
        .await
        .unwrap();
    assert_eq!(decoded.credentials.len(), 1);
    assert_eq!(decoded.holder().map(Uri::as_str), Some(EXAMPLE_DID));

    // Expired on 2029-02-08, not valid before 2024-02-08.
    let late = options().with_time(TimeOptions::at(
        "2030-01-01T00:00:00Z".parse::<Timestamp>().unwrap(),
    ));
    let error = example_validator()
        .validate(&example_jwt(), &example_did(), &late)
        .await
        .unwrap_err();
    assert!(matches!(
        presentation_error(error),
        ValidationError::Expired { .. }
    ));
    let early = options().with_time(TimeOptions::at(
        "2024-01-01T00:00:00Z".parse::<Timestamp>().unwrap(),
    ));
    let error = example_validator()
        .validate(&example_jwt(), &example_did(), &early)
        .await
        .unwrap_err();
    assert!(matches!(
        presentation_error(error),
        ValidationError::NotYetValid { .. }
    ));
}

#[tokio::test]
async fn published_example_key_does_not_verify() {
    // The key the example document shows, under `authentication` and `assertionMethod`.
    let mut document = json("did_document");
    let shown = document["verificationMethod"][0].clone();
    assert_eq!(
        shown["publicKeyJwk"]["x"],
        "VCpo2LMLhn6iWku8MKvSLg2ZAoC-nlOyPVQaO3FxVeQ"
    );
    document["authentication"] = json!([EXAMPLE_KID]);
    let document: DidDocument = serde_json::from_value(document).unwrap();
    let validator = LinkedVpValidator::new(resolver([document]), DefaultVerifier);
    let error = validator
        .validate(&example_jwt(), &example_did(), &options())
        .await
        .unwrap_err();
    let error = presentation_error(error);
    assert!(matches!(error, ValidationError::Signature(_)), "{error:?}");
}

#[tokio::test]
async fn example_key_must_be_under_authentication() {
    let only_assertion = example_document(json("verification_method"), &["assertionMethod"]);
    let validator = LinkedVpValidator::new(resolver([only_assertion]), DefaultVerifier);
    let error = validator
        .validate(&example_jwt(), &example_did(), &options())
        .await
        .unwrap_err();
    assert!(matches!(
        presentation_error(error),
        ValidationError::KeyResolution { .. }
    ));

    // Under `authentication` only, the presentation verifies and its credential, which needs
    // `assertionMethod`, does not.
    let only_authentication = example_document(json("verification_method"), &["authentication"]);
    let validator = LinkedVpValidator::new(resolver([only_authentication]), DefaultVerifier);
    let error = validator
        .validate(&example_jwt(), &example_did(), &options())
        .await
        .unwrap_err();
    assert!(matches!(
        credential_errors(error).as_slice(),
        [(0, ValidationError::KeyResolution { .. })]
    ));
}

#[tokio::test]
async fn example_fetched_from_the_example_document() {
    let web = Web::default().serving(EXAMPLE_URL, 200, vector("jwt"));
    let client = client(web, example_validator());
    let reports = client
        .validate_document(&verifiable_example_document(), &options())
        .await;
    assert_eq!(reports.len(), 2);
    assert_eq!(reports[0].service.as_str(), "did:example:123#foo");
    assert_eq!(reports[0].url.as_ref(), Some(&url(EXAMPLE_URL)));
    assert_eq!(
        reports[0]
            .result
            .as_ref()
            .unwrap()
            .as_vcdm11()
            .unwrap()
            .credentials
            .len(),
        1
    );
    assert_eq!(reports[1].service.as_str(), "did:example:123#baz");
    assert!(matches!(
        &reports[1].result,
        Err(LinkedVpError::UnsupportedEndpoint(found)) if *found == url(IPFS_URL)
    ));
    // The IPFS endpoint is never handed to the HTTP client.
    assert_eq!(client.http().fetched(), [EXAMPLE_URL]);
}

#[tokio::test]
async fn example_fetched_by_did() {
    let web = Web::default().serving(EXAMPLE_URL, 200, vector("jwt"));
    let client = client(web, example_validator());
    let reports = client
        .validate_did(&example_did(), &options())
        .await
        .unwrap();
    assert!(reports[0].result.is_ok());
    assert_eq!(
        client
            .validator()
            .presentation_validator()
            .credential_validator()
            .resolver()
            .methods(),
        ["example", "key"]
    );

    let error = client
        .validate_did(&Did::parse("did:example:unknown").unwrap(), &options())
        .await
        .unwrap_err();
    assert!(
        matches!(error, LinkedVpError::Resolution(error) if error == ResolutionErrorKind::NotFound)
    );
}

#[tokio::test]
async fn hashlinked_urls_are_fetched_as_written() {
    let mut document = json("did_document_hashlinks");
    document["verificationMethod"] = json!([json("verification_method")]);
    document["authentication"] = json!([EXAMPLE_KID]);
    document["assertionMethod"] = json!([EXAMPLE_KID]);
    let document: DidDocument = serde_json::from_value(document).unwrap();
    let hashlinked = "https://bar.example.com/verifiable-presentation.jsonld?hl=z3aq31uzgnZBuWNzUB";
    let web = Web::default().serving(hashlinked, 200, vector("jwt"));
    let client = client(web, example_validator());
    let reports = client.validate_document(&document, &options()).await;
    assert!(reports[0].result.is_ok());
    assert_eq!(client.http().fetched(), [hashlinked]);
}

#[tokio::test]
async fn json_ld_example_is_unsupported() {
    let web = Web::default().serving(EXAMPLE_URL, 200, vector("json_ld"));
    let client = client(web, example_validator());
    assert!(matches!(
        client.fetch(&url(EXAMPLE_URL)).await,
        Err(LinkedVpError::UnsupportedFormat(found)) if found == url(EXAMPLE_URL)
    ));
}

#[tokio::test]
async fn top_level_payload_is_not_a_vcdm_jwt() {
    // The specification's "decoded JWT payload" example has the presentation members at the top
    // level; VCDM 1.1 puts them in `vp`. The token is signed by the same key and still refused.
    let flat: Jwt = vector("flat_jwt").trim().parse().unwrap();
    assert!(matches!(
        decode(&flat),
        Err(ValidationError::Credential(CredentialError::MissingClaim(
            "vp"
        )))
    ));
    let error = example_validator()
        .validate(&flat, &example_did(), &options())
        .await
        .unwrap_err();
    assert!(matches!(
        presentation_error(error),
        ValidationError::Credential(CredentialError::MissingClaim("vp"))
    ));
}

// Presentations built here, by the RFC 8037 key behind a `did:key`: the shared issuer, here
// holding.

type Holder = Party<Ed25519Signer>;

fn holder() -> Holder {
    fixtures::issuer()
}

fn did_key_validator() -> LinkedVpValidator<Resolver> {
    LinkedVpValidator::new(resolver([]), DefaultVerifier)
}

/// A credential `holder` issued about `subject`, signed with `typ` `JWT`.
async fn credential(holder: &Holder, subject: &Did) -> Jwt {
    let credential = Credential::new(
        &holder.did,
        "2024-01-01T00:00:00Z".parse::<Timestamp>().unwrap(),
        Subject::new(subject.clone()).with_property("name", "Example LLC"),
    )
    .with_type("OrganizationCredential");
    let header = JwsHeader::new(JwsAlgorithm::EdDSA)
        .with_typ("JWT")
        .with_kid(holder.kid.as_str());
    Jwt::sign(
        &header,
        &credential.to_jwt_claims().unwrap(),
        &holder.signer,
    )
    .await
    .unwrap()
}

fn builder(holder: &Holder) -> LinkedPresentationBuilder {
    LinkedPresentationBuilder::new(holder.did.clone())
        .with_id(Uri::parse(PUBLISHED_URL).unwrap())
        .with_issued_at("2024-01-01T00:00:00Z".parse::<Timestamp>().unwrap())
        .with_expiration("2026-01-01T00:00:00Z".parse::<Timestamp>().unwrap())
}

/// `claims` signed by the holder, with `typ` when given.
async fn sign(holder: &Holder, claims: &JwtClaims, typ: Option<&str>) -> Jwt {
    let mut header = JwsHeader::new(JwsAlgorithm::EdDSA).with_kid(holder.kid.as_str());
    if let Some(typ) = typ {
        header = header.with_typ(typ);
    }
    Jwt::sign(&header, claims, &holder.signer).await.unwrap()
}

#[tokio::test]
async fn round_trip_over_did_key() {
    let holder = holder();
    let builder = builder(&holder).with_credential(credential(&holder, &holder.did).await);
    let jwt = builder.sign(&holder.kid, &holder.signer).await.unwrap();

    let mut document = resolver([]).resolve_document(&holder.did).await.unwrap();
    document.context = Some(Context::uris([Context::DID_V1, CONTEXT]));
    document
        .insert_service(
            service(holder.did.join("#linked-vp").unwrap(), [url(PUBLISHED_URL)]).unwrap(),
        )
        .unwrap();
    // A service of another type is not fetched.
    document
        .insert_service(Service::new(
            holder.did.join("#other").unwrap(),
            "LinkedDomains",
            Uri::parse("https://holder.example").unwrap(),
        ))
        .unwrap();

    let web = Web::default().serving(PUBLISHED_URL, 200, format!("\n{jwt}\n"));
    let client = client(web, did_key_validator());
    let reports = client.validate_document(&document, &options()).await;
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].service, holder.did.join("#linked-vp").unwrap());
    let decoded = reports[0].result.as_ref().unwrap().as_vcdm11().unwrap();
    assert_eq!(decoded.presentation, builder.presentation());
    assert_eq!(decoded.header.typ.as_deref(), Some("JWT"));
    assert_eq!(decoded.claims, builder.jwt_claims().unwrap());
    assert_eq!(decoded.claims.sub.as_deref(), Some(holder.did.as_str()));
    assert!(decoded.claims.aud.is_none());
    assert!(!decoded.claims.additional.contains_key("nonce"));
    assert_eq!(decoded.credentials.len(), 1);
    assert_eq!(client.http().fetched(), [PUBLISHED_URL]);

    // An ordinary VCDM 1.1 presentation, so the plain validator accepts it too.
    let plain = JwtPresentationValidator::new(resolver([]), DefaultVerifier)
        .validate(&jwt, &options().presentation_options())
        .await
        .unwrap();
    assert_eq!(plain.presentation, builder.presentation());
}

#[tokio::test]
async fn built_presentation_is_deterministic() {
    let holder = holder();
    let builder = builder(&holder).with_credential(credential(&holder, &holder.did).await);
    let first = builder.sign(&holder.kid, &holder.signer).await.unwrap();
    let second = builder
        .clone()
        .sign(&holder.kid, &holder.signer)
        .await
        .unwrap();
    assert_eq!(first, second);
    let claims = builder.jwt_claims().unwrap();
    assert_eq!(claims.iss.as_deref(), Some(holder.did.as_str()));
    assert_eq!(claims.jti.as_deref(), Some(PUBLISHED_URL));
    assert_eq!(
        (claims.iat, claims.nbf, claims.exp),
        (Some(1704067200), Some(1704067200), Some(1767225600))
    );
    assert_eq!(
        Presentation::from_jwt_claims(&claims).unwrap(),
        builder.presentation()
    );
    // Without an expiration there is no `exp`, and without an id no `jti`.
    let bare = LinkedPresentationBuilder::new(holder.did.clone())
        .jwt_claims()
        .unwrap();
    assert!(bare.exp.is_none() && bare.jti.is_none());
    assert_eq!(bare.iat, bare.nbf);
}

#[tokio::test]
async fn builder_refuses_a_key_of_another_did() {
    let holder = holder();
    let other = DidUrl::parse("did:example:other#key-1").unwrap();
    assert!(matches!(
        builder(&holder).sign(&other, &holder.signer).await,
        Err(LinkedVpError::Validation(ValidationError::HolderMismatch { key, .. }))
            if *key == KeyReference::DidUrl(other.clone())
    ));
}

#[tokio::test]
async fn presentation_without_expiration_validates() {
    let holder = holder();
    let mut builder = builder(&holder);
    builder.expiration = None;
    let jwt = builder.sign(&holder.kid, &holder.signer).await.unwrap();
    let far = options().with_time(TimeOptions::at(
        "2100-01-01T00:00:00Z".parse::<Timestamp>().unwrap(),
    ));
    did_key_validator()
        .validate(&jwt, &holder.did, &far)
        .await
        .unwrap();
}

#[tokio::test]
async fn expired_presentation_fails() {
    let holder = holder();
    let jwt = builder(&holder)
        .sign(&holder.kid, &holder.signer)
        .await
        .unwrap();
    let late = options().with_time(TimeOptions::at(
        "2026-01-01T00:00:00Z".parse::<Timestamp>().unwrap(),
    ));
    let error = did_key_validator()
        .validate(&jwt, &holder.did, &late)
        .await
        .unwrap_err();
    assert!(matches!(
        presentation_error(error),
        ValidationError::Expired { .. }
    ));
}

#[tokio::test]
async fn holder_must_be_the_linking_did() {
    let holder = holder();
    let jwt = builder(&holder)
        .sign(&holder.kid, &holder.signer)
        .await
        .unwrap();
    let error = did_key_validator()
        .validate(&jwt, &example_did(), &options())
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        LinkedVpError::HolderMismatch { did, holder: found } if did == example_did() && found == holder.did
    ));
}

#[tokio::test]
async fn key_of_another_did_is_refused_before_resolving_it() {
    let holder = holder();
    let claims = builder(&holder).jwt_claims().unwrap();
    let foreign = DidUrl::parse("did:example:attacker#key-1").unwrap();
    let header = JwsHeader::new(JwsAlgorithm::EdDSA)
        .with_typ("JWT")
        .with_kid(foreign.as_str());
    let jwt = Jwt::sign(&header, &claims, &holder.signer).await.unwrap();

    let documents = std::sync::Arc::new(Documents::new([]));
    let resolver = Resolver::builder()
        .with(DidKey::default())
        .with_arc(documents.clone())
        .build();
    let error = LinkedVpValidator::new(resolver, DefaultVerifier)
        .validate(&jwt, &holder.did, &options())
        .await
        .unwrap_err();
    assert!(matches!(
        presentation_error(error),
        ValidationError::HolderMismatch { key, .. } if *key == KeyReference::DidUrl(foreign.clone())
    ));
    assert_eq!(documents.calls.load(Ordering::SeqCst), 0);
}

/// A certificate chain beside the `kid` sends the resolver to no DID document, so the `kid` is
/// the reference checked against the linking DID.
#[tokio::test]
async fn a_chain_beside_the_kid_leaves_the_kid_to_check() {
    let holder = holder();
    let claims = builder(&holder).jwt_claims().unwrap();
    let mut header = JwsHeader::new(JwsAlgorithm::EdDSA)
        .with_typ("JWT")
        .with_kid(holder.kid.as_str());
    // An empty `SEQUENCE`: the DID resolver reads no chain.
    header.additional.insert("x5c".to_owned(), json!(["MAA="]));
    let jwt = Jwt::sign(&header, &claims, &holder.signer).await.unwrap();

    let decoded = did_key_validator()
        .validate(&jwt, &holder.did, &options())
        .await
        .unwrap();
    assert_eq!(decoded.holder(), Some(&Uri::from(holder.did.clone())));
}

#[tokio::test]
async fn embedded_key_must_be_the_did_jwk_of_the_holder() {
    let signer = Ed25519Signer::rfc8037();
    let did = DidJwk::did(&signer.public_jwk()).unwrap();
    let claims = LinkedPresentationBuilder::new(did.clone())
        .with_id(Uri::parse(PUBLISHED_URL).unwrap())
        .with_issued_at("2024-01-01T00:00:00Z".parse::<Timestamp>().unwrap())
        .with_expiration("2026-01-01T00:00:00Z".parse::<Timestamp>().unwrap())
        .jwt_claims()
        .unwrap();
    let mut header = JwsHeader::new(JwsAlgorithm::EdDSA).with_typ("JWT");
    header.jwk = Some(signer.public_jwk());
    let jwt = Jwt::sign(&header, &claims, &signer).await.unwrap();
    let validator = LinkedVpValidator::new(
        CompositeKeyResolver::new().with(JwkResolver),
        DefaultVerifier,
    );
    let decoded = validator.validate(&jwt, &did, &options()).await.unwrap();
    assert_eq!(decoded.holder(), Some(&Uri::from(did.clone())));

    // An embedded key binds only to its `did:jwk`, not to the same key's `did:key`.
    let mut claims = claims;
    let other = DidKey::did(&signer.public_jwk()).unwrap();
    claims.iss = Some(other.to_string());
    claims.additional["vp"]["holder"] = json!(other.as_str());
    let jwt = Jwt::sign(&header, &claims, &signer).await.unwrap();
    let error = validator
        .validate(&jwt, &other, &options())
        .await
        .unwrap_err();
    assert!(matches!(
        presentation_error(error),
        ValidationError::HolderMismatch { key, .. } if matches!(*key, KeyReference::Jwk(_))
    ));
}

#[tokio::test]
async fn iss_must_agree_with_holder() {
    let holder = holder();
    let mut claims = builder(&holder).jwt_claims().unwrap();
    claims.additional["vp"]["holder"] = json!("did:example:other");
    let jwt = sign(&holder, &claims, Some("JWT")).await;
    let error = did_key_validator()
        .validate(&jwt, &holder.did, &options())
        .await
        .unwrap_err();
    assert!(matches!(
        presentation_error(error),
        ValidationError::Credential(_)
    ));
}

#[tokio::test]
async fn audience_and_nonce_are_ignored() {
    let holder = holder();
    let claims = builder(&holder)
        .jwt_claims()
        .unwrap()
        .with_aud("did:example:verifier")
        .with_claim("nonce", "n-0S6_WzA2Mj");
    let jwt = sign(&holder, &claims, Some("JWT")).await;
    did_key_validator()
        .validate(&jwt, &holder.did, &options())
        .await
        .unwrap();
}

#[tokio::test]
async fn typ_values() {
    let holder = holder();
    let claims = builder(&holder).jwt_claims().unwrap();
    for typ in [
        None,
        Some("JWT"),
        Some(PRESENTATION_TYP[0]),
        Some(PRESENTATION_TYP[1]),
    ] {
        let jwt = sign(&holder, &claims, typ).await;
        assert!(
            did_key_validator()
                .validate(&jwt, &holder.did, &options())
                .await
                .is_ok(),
            "{typ:?}"
        );
        assert!(decode(&jwt).is_ok(), "{typ:?}");
    }
    for typ in ["vp+jwt", "vp+ld+json", "jwt"] {
        let jwt = sign(&holder, &claims, Some(typ)).await;
        let error = did_key_validator()
            .validate(&jwt, &holder.did, &options())
            .await
            .unwrap_err();
        assert!(
            matches!(presentation_error(error), ValidationError::UnexpectedTyp { found, .. } if found == typ)
        );
    }
}

#[tokio::test]
async fn credential_typ_values() {
    let holder = holder();
    let mut issued = Vec::new();
    for typ in ["JWT", CREDENTIAL_TYP[0], CREDENTIAL_TYP[1], "vc+jwt"] {
        let credential = Credential::new(
            &holder.did,
            "2024-01-01T00:00:00Z".parse::<Timestamp>().unwrap(),
            Subject::new(holder.did.clone()),
        );
        let header = JwsHeader::new(JwsAlgorithm::EdDSA)
            .with_typ(typ)
            .with_kid(holder.kid.as_str());
        issued.push(
            Jwt::sign(
                &header,
                &credential.to_jwt_claims().unwrap(),
                &holder.signer,
            )
            .await
            .unwrap(),
        );
    }
    let builder = issued
        .into_iter()
        .fold(builder(&holder), LinkedPresentationBuilder::with_credential);
    let jwt = builder.sign(&holder.kid, &holder.signer).await.unwrap();
    let error = did_key_validator()
        .validate(
            &jwt,
            &holder.did,
            &options().with_fail_fast(FailFast::AllErrors),
        )
        .await
        .unwrap_err();
    // `vc+jwt` is the VCDM 2.0 credential profile, not one a linked VCDM 1.1 presentation takes.
    assert!(matches!(
        credential_errors(error).as_slice(),
        [(3, ValidationError::UnexpectedTyp { found, .. })] if found == "vc+jwt"
    ));
}

#[tokio::test]
async fn credential_subjects_must_be_the_holder() {
    let holder = holder();
    let stranger = Did::parse("did:example:stranger").unwrap();
    let jwt = builder(&holder)
        .with_credential(credential(&holder, &stranger).await)
        .with_credential(credential(&holder, &holder.did).await)
        .with_credential(credential(&holder, &stranger).await)
        .sign(&holder.kid, &holder.signer)
        .await
        .unwrap();

    let error = did_key_validator()
        .validate(&jwt, &holder.did, &options())
        .await
        .unwrap_err();
    assert!(matches!(
        credential_errors(error).as_slice(),
        [(0, ValidationError::SubjectHolderMismatch { .. })]
    ));
    let all = options().with_fail_fast(FailFast::AllErrors);
    let error = did_key_validator()
        .validate(&jwt, &holder.did, &all)
        .await
        .unwrap_err();
    let indices: Vec<usize> = credential_errors(error)
        .into_iter()
        .map(|(i, _)| i)
        .collect();
    assert_eq!(indices, [0, 2]);

    let any = options().with_subject_holder(SubjectHolderRelationship::Any);
    let decoded = did_key_validator()
        .validate(&jwt, &holder.did, &any)
        .await
        .unwrap();
    assert_eq!(decoded.credentials.len(), 3);
}

// Services.

#[test]
fn service_entries() {
    let id = DidUrl::parse("did:example:123#vp").unwrap();
    let one = service(id.clone(), [url(EXAMPLE_URL)]).unwrap();
    assert!(one.has_type(SERVICE_TYPE));
    assert_eq!(
        serde_json::to_value(&one).unwrap(),
        json!({ "id": "did:example:123#vp", "type": SERVICE_TYPE, "serviceEndpoint": EXAMPLE_URL })
    );
    let two = service(id.clone(), [url(EXAMPLE_URL), url(PUBLISHED_URL)]).unwrap();
    assert_eq!(
        serde_json::to_value(&two).unwrap()["serviceEndpoint"],
        json!([EXAMPLE_URL, PUBLISHED_URL])
    );
    assert!(matches!(
        service(id.clone(), []),
        Err(LinkedVpError::InvalidService { id: found, .. }) if found == id
    ));
    // WHATWG leaves `|` unescaped in a path, which RFC 3986 does not allow in a URI.
    let piped = url("https://holder.example/a|b");
    assert_eq!(piped.as_str(), "https://holder.example/a|b");
    let error = service(id.clone(), [piped]).unwrap_err();
    assert!(
        matches!(&error, LinkedVpError::InvalidService { reason, .. } if reason.contains("is not a URI"))
    );
    assert!(
        std::error::Error::source(&error)
            .unwrap()
            .is::<identity_kit::did::DidError>()
    );

    let mut document = DidDocument::new(Did::parse(EXAMPLE_DID).unwrap());
    document.insert_service(two).unwrap();
    let linked: Vec<_> = services(&document).map(Result::unwrap).collect();
    assert_eq!(linked[0].urls, [url(EXAMPLE_URL), url(PUBLISHED_URL)]);
}

#[tokio::test]
async fn invalid_service_entries_are_reported() {
    let document: DidDocument = serde_json::from_value(json!({
        "id": EXAMPLE_DID,
        "service": [
            { "id": "did:example:123#map", "type": SERVICE_TYPE, "serviceEndpoint": { "origins": [EXAMPLE_URL] } },
            { "id": "did:example:123#bad", "type": SERVICE_TYPE, "serviceEndpoint": ["https://[bad"] },
            { "id": "did:example:123#several-types", "type": ["Other", SERVICE_TYPE], "serviceEndpoint": EXAMPLE_URL },
            { "id": "did:example:123#other", "type": "LinkedDomains", "serviceEndpoint": "https://example.com" }
        ]
    }))
    .unwrap();
    let linked: Vec<_> = services(&document).collect();
    assert_eq!(linked.len(), 3);
    assert!(
        matches!(&linked[0], Err(LinkedVpError::InvalidService { id, .. }) if id.as_str() == "did:example:123#map")
    );
    assert!(
        matches!(&linked[1], Err(LinkedVpError::InvalidService { id, .. }) if id.as_str() == "did:example:123#bad")
    );
    assert!(linked[2].is_ok());

    let web = Web::default().serving(EXAMPLE_URL, 200, vector("jwt"));
    let client = client(web, example_validator());
    let reports = client.validate_document(&document, &options()).await;
    assert_eq!(reports.len(), 3);
    assert!(reports[0].url.is_none() && reports[1].url.is_none());
    assert!(matches!(
        reports[0].result,
        Err(LinkedVpError::InvalidService { .. })
    ));
    assert!(reports[2].result.is_ok());
    assert_eq!(client.http().fetched(), [EXAMPLE_URL]);
}

#[tokio::test]
async fn urls_past_the_limit_are_reported_without_fetching() {
    let third = "https://holder.example/third.jwt";
    let document: DidDocument = serde_json::from_value(json!({
        "id": EXAMPLE_DID,
        "service": [
            { "id": "did:example:123#map", "type": SERVICE_TYPE, "serviceEndpoint": { "origins": [EXAMPLE_URL] } },
            { "id": "did:example:123#vps", "type": SERVICE_TYPE, "serviceEndpoint": [EXAMPLE_URL, PUBLISHED_URL, third] }
        ]
    }))
    .unwrap();
    let web = Web::default()
        .serving(EXAMPLE_URL, 200, vector("jwt"))
        .serving(PUBLISHED_URL, 404, "");
    let client = client(web, example_validator());
    assert_eq!(client.max_urls(), 32);
    let client = client.with_max_urls(2);
    let reports = client.validate_document(&document, &options()).await;
    assert_eq!(reports.len(), 4);
    assert!(matches!(
        reports[0].result,
        Err(LinkedVpError::InvalidService { .. })
    ));
    assert!(reports[1].result.is_ok());
    assert!(matches!(
        reports[2].result,
        Err(LinkedVpError::HttpStatus { status: 404, .. })
    ));
    assert_eq!(reports[3].url.as_ref(), Some(&url(third)));
    assert!(matches!(
        reports[3].result,
        Err(LinkedVpError::TooManyUrls(2))
    ));
    // The invalid entry does not count, and the URL past the limit is never requested.
    assert_eq!(client.http().fetched(), [EXAMPLE_URL, PUBLISHED_URL]);
}

#[tokio::test]
async fn an_endpoint_uri_that_is_not_a_url_fails_alone() {
    // A valid URI whose port is out of range, so not a URL.
    let out_of_range = "https://example.org:99999/vp";
    let document: DidDocument = serde_json::from_value(json!({
        "id": EXAMPLE_DID,
        "service": [
            { "id": "did:example:123#vps", "type": SERVICE_TYPE, "serviceEndpoint": [out_of_range, EXAMPLE_URL] },
            { "id": "did:example:123#map", "type": SERVICE_TYPE, "serviceEndpoint": { "origins": [EXAMPLE_URL] } }
        ]
    }))
    .unwrap();
    let linked: Vec<_> = services(&document).collect();
    let vps = linked[0].as_ref().unwrap();
    assert_eq!(vps.urls, [url(EXAMPLE_URL)]);
    assert_eq!(
        vps.invalid_urls,
        [(
            Uri::parse(out_of_range).unwrap(),
            url::ParseError::InvalidPort
        )]
    );
    // A map endpoint names no URL, so the service still fails as a whole.
    assert!(
        matches!(&linked[1], Err(LinkedVpError::InvalidService { id, .. }) if id.as_str() == "did:example:123#map")
    );

    let web = Web::default().serving(EXAMPLE_URL, 200, vector("jwt"));
    let client = client(web, example_validator());
    let reports = client.validate_document(&document, &options()).await;
    assert_eq!(reports.len(), 3);
    assert!(reports[0].url.is_none());
    assert!(matches!(
        &reports[0].result,
        Err(LinkedVpError::InvalidService { id, reason, .. })
            if id.as_str() == "did:example:123#vps" && reason.contains(out_of_range)
    ));
    assert_eq!(reports[1].url.as_ref(), Some(&url(EXAMPLE_URL)));
    assert!(reports[1].result.is_ok());
    assert!(matches!(
        reports[2].result,
        Err(LinkedVpError::InvalidService { .. })
    ));
    assert_eq!(client.http().fetched(), [EXAMPLE_URL]);
}

#[tokio::test]
async fn a_credential_entry_that_is_not_a_jwt_fails_alone() {
    let holder = holder();
    let mut claims = builder(&holder)
        .with_credential(credential(&holder, &holder.did).await)
        .jwt_claims()
        .unwrap();
    let entries = claims.additional["vp"]["verifiableCredential"]
        .as_array_mut()
        .unwrap();
    entries.push(json!("not-a-jwt"));
    entries.push(json!(42));
    let jwt = sign(&holder, &claims, None).await;

    let decoded = decode(&jwt).unwrap();
    assert_eq!(decoded.holder(), Some(&Uri::from(holder.did.clone())));
    assert_eq!(decoded.presentation.verifiable_credential.len(), 1);
    let [Ok(valid), Err(not_a_jwt), Err(not_a_string)] = decoded.credentials.as_slice() else {
        panic!("one result per entry: {:?}", decoded.credentials);
    };
    assert_eq!(valid.credential.issuer.id(), &Uri::from(holder.did.clone()));
    assert!(matches!(not_a_jwt, ValidationError::Jws(_)));
    assert!(matches!(
        not_a_string,
        ValidationError::Credential(CredentialError::InvalidClaim { claim: "vp", .. })
    ));

    // The holder signed the entries, so the presentation verifies; the entries fail alone.
    let error = did_key_validator()
        .validate(
            &jwt,
            &holder.did,
            &options().with_fail_fast(FailFast::AllErrors),
        )
        .await
        .unwrap_err();
    let errors = credential_errors(error);
    assert_eq!(
        errors.iter().map(|(index, _)| *index).collect::<Vec<_>>(),
        [1, 2]
    );
    assert!(matches!(errors[0].1, ValidationError::Jws(_)));
    let error = did_key_validator()
        .validate(&jwt, &holder.did, &options())
        .await
        .unwrap_err();
    assert_eq!(credential_errors(error).len(), 1);
}

// Fetching.

#[tokio::test]
async fn fetch_failures() {
    let web = Web::default()
        .serving("https://holder.example/gone", 410, vector("jwt"))
        .failing("https://holder.example/refused", "connection refused")
        .serving("https://holder.example/binary", 200, vec![0xff, 0xfe])
        .serving("https://holder.example/text", 200, "not a token")
        .serving("https://holder.example/empty", 200, "  \n")
        .serving("https://holder.example/missing", 404, "");
    let client = client(web, example_validator());
    assert!(matches!(
        client.fetch(&url("https://holder.example/gone")).await,
        Err(LinkedVpError::HttpStatus { status: 410, .. })
    ));
    assert!(matches!(
        client.fetch(&url("https://holder.example/missing")).await,
        Err(LinkedVpError::HttpStatus { status: 404, .. })
    ));
    let error = client
        .fetch(&url("https://holder.example/refused"))
        .await
        .unwrap_err();
    assert!(matches!(&error, LinkedVpError::Http { .. }));
    assert_eq!(
        std::error::Error::source(&error).map(ToString::to_string),
        Some("connection refused".to_owned())
    );
    for path in ["binary", "text", "empty"] {
        let target = url(&format!("https://holder.example/{path}"));
        let error = client.fetch(&target).await.unwrap_err();
        assert!(
            matches!(&error, LinkedVpError::InvalidBody { url, .. } if *url == target),
            "{path}"
        );
        // The UTF-8 error of a binary body, the `JwsError` of a text that is not a JWS.
        let source = std::error::Error::source(&error).unwrap();
        if path == "binary" {
            assert!(source.is::<core::str::Utf8Error>(), "{error}");
        } else {
            assert!(source.is::<identity_kit::jose::JwsError>(), "{error}");
        }
    }
    // Plain HTTP and other schemes are refused without a request.
    for refused in ["http://holder.example/vp.jwt", IPFS_URL] {
        assert!(matches!(
            client.fetch(&url(refused)).await,
            Err(LinkedVpError::UnsupportedEndpoint(_))
        ));
    }
    assert!(
        !client
            .http()
            .fetched()
            .iter()
            .any(|fetched| fetched.starts_with("http:") || fetched.starts_with("ipfs:"))
    );
}

// The accepted `typ` set of the general validators, which the linked presentation validator
// builds on.

#[tokio::test]
async fn validators_accept_additional_typ_only_when_asked() {
    let holder = holder();
    let credential = {
        let credential = Credential::new(
            &holder.did,
            "2024-01-01T00:00:00Z".parse::<Timestamp>().unwrap(),
            Subject::new(holder.did.clone()),
        );
        sign(
            &holder,
            &credential.to_jwt_claims().unwrap(),
            Some("vc+ld+jwt"),
        )
        .await
    };
    let credentials = JwtCredentialValidator::new(resolver([]), DefaultVerifier);
    let strict = CredentialValidationOptions::new().with_time(TimeOptions::at(now()));
    assert!(matches!(
        credentials.validate(&credential, &strict).await,
        Err(ValidationError::UnexpectedTyp { expected: "JWT", found }) if found == "vc+ld+jwt"
    ));
    let lenient = strict.clone().with_additional_typ("vc+ld+jwt");
    credentials.validate(&credential, &lenient).await.unwrap();

    let claims = builder(&holder)
        .with_credential(credential)
        .jwt_claims()
        .unwrap();
    let presentation = sign(&holder, &claims, Some("vp+ld+jwt")).await;
    let presentations = JwtPresentationValidator::new(resolver([]), DefaultVerifier);
    let strict = PresentationValidationOptions::new()
        .with_time(TimeOptions::at(now()))
        .with_credentials(lenient.clone());
    assert!(matches!(
        presentations.validate(&presentation, &strict).await,
        Err(PresentationValidationError { presentation: Some(error), .. })
            if matches!(*error, ValidationError::UnexpectedTyp { .. })
    ));
    let lenient_presentation = strict.clone().with_additional_typ("vp+ld+jwt");
    presentations
        .validate(&presentation, &lenient_presentation)
        .await
        .unwrap();
    // The credentials keep their own set.
    let strict_credentials = lenient_presentation
        .with_credentials(CredentialValidationOptions::new().with_time(TimeOptions::at(now())));
    assert!(matches!(
        presentations.validate(&presentation, &strict_credentials).await,
        Err(PresentationValidationError { presentation: None, credentials, .. })
            if matches!(credentials.get(&0), Some(ValidationError::UnexpectedTyp { .. }))
    ));
}

/// With a client for local development, a presentation at an `http` endpoint on the local
/// machine is fetched; any other client refuses it without sending a request.
#[cfg(feature = "local-network")]
mod local_network {
    use identity_kit::methods::web::ReqwestClient;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::common::http::DefaultPolicy;
    use super::*;

    async fn serving_the_presentation() -> (MockServer, Url) {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/linked-vp.jwt"))
            .respond_with(ResponseTemplate::new(200).set_body_string(example_jwt().as_str()))
            .mount(&server)
            .await;
        let endpoint = url(&format!(
            "http://127.0.0.1:{}/linked-vp.jwt",
            server.address().port()
        ));
        (server, endpoint)
    }

    fn loopback() -> ReqwestClient {
        ReqwestClient::builder()
            .dangerous_allow_loopback()
            .build()
            .unwrap()
    }

    #[tokio::test]
    async fn fetches_an_http_endpoint_on_loopback() {
        let (server, endpoint) = serving_the_presentation().await;
        let client = LinkedVpClient::new(loopback(), example_validator());
        assert_eq!(client.fetch(&endpoint).await.unwrap(), example_jwt());
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].url.scheme(), "http");
    }

    #[tokio::test]
    async fn other_clients_refuse_an_http_endpoint() {
        let (server, endpoint) = serving_the_presentation().await;
        let unsupported = |result: Result<Jwt, LinkedVpError>| matches!(result, Err(LinkedVpError::UnsupportedEndpoint(found)) if found == endpoint);
        let hardened = LinkedVpClient::new(ReqwestClient::new().unwrap(), example_validator());
        assert!(unsupported(hardened.fetch(&endpoint).await));
        // A custom client keeps the default: no plain `http`.
        let web = Web::default();
        let custom = LinkedVpClient::new(DefaultPolicy(&web), example_validator());
        assert!(unsupported(custom.fetch(&endpoint).await));
        assert!(web.fetched().is_empty());
        assert!(server.received_requests().await.unwrap().is_empty());
        // Nor does allowing `http` let another scheme through.
        let local = LinkedVpClient::new(loopback(), example_validator());
        let ipfs = url("ipfs://bafybeihkoviema7g3gxyt6la7vd5ho32ictqbilu3wnlo3rs7ewhnp7lly");
        assert!(matches!(
            local.fetch(&ipfs).await,
            Err(LinkedVpError::UnsupportedEndpoint(_))
        ));
    }

    #[tokio::test]
    async fn a_public_host_over_http_is_refused_by_the_client() {
        let client = LinkedVpClient::new(loopback(), example_validator());
        let result = client
            .fetch(&url("http://93.184.216.34/linked-vp.jwt"))
            .await;
        assert!(
            matches!(&result, Err(LinkedVpError::Http { source, .. }) if source.to_string().contains("not an HTTPS URL")),
            "{result:?}"
        );
    }
}

// VCDM 2.0 presentations secured with VC-JOSE-COSE (`vp+jwt`), their credentials enveloped,
// built by the same holder.

/// A VCDM 2.0 credential `holder` issued about `subject`.
fn credential_v2(holder: &Holder, subject: &Did) -> CredentialV2 {
    CredentialV2::new(
        &holder.did,
        Subject::new(subject.clone()).with_property("name", "Example LLC"),
    )
    .with_type("OrganizationCredential")
    .with_valid_from("2024-01-01T00:00:00Z".parse::<Timestamp>().unwrap())
}

/// The credential `holder` issued about `subject`, as a `vc+jwt` envelope.
async fn jwt_envelope(holder: &Holder, subject: &Did) -> EnvelopedVc {
    let header = JwsHeader::new(JwsAlgorithm::EdDSA)
        .with_typ(CredentialV2::JWT_TYP)
        .with_kid(holder.kid.as_str());
    let jwt = Jwt::sign(
        &header,
        &credential_v2(holder, subject).to_jwt_claims(),
        &holder.signer,
    )
    .await
    .unwrap();
    EnvelopedVc::from_jwt(&jwt)
}

/// The credential `holder` issued about `subject` secured with SD-JWT, `name` selectively
/// disclosable, as a `vc+sd-jwt` envelope holding every disclosure.
#[cfg(feature = "sd-jwt")]
async fn sd_jwt_envelope(holder: &Holder, subject: &Did) -> EnvelopedVc {
    let issued =
        identity_kit::sd_jwt_vc::SdJwtCredentialV2Builder::new(credential_v2(holder, subject))
            .with_kid(holder.kid.as_str())
            .conceal(["credentialSubject", "name"])
            .sign(&holder.signer)
            .await
            .unwrap();
    assert_eq!(issued.sd_jwt().disclosures().len(), 1);
    EnvelopedVc::from_sd_jwt(issued.sd_jwt())
}

fn builder_v2(holder: &Holder) -> LinkedPresentationV2Builder {
    LinkedPresentationV2Builder::new(holder.did.clone())
        .with_id(Uri::parse(PUBLISHED_URL).unwrap())
        .with_issued_at("2024-01-01T00:00:00Z".parse::<Timestamp>().unwrap())
        .with_expiration("2026-01-01T00:00:00Z".parse::<Timestamp>().unwrap())
}

#[cfg(feature = "sd-jwt")]
#[tokio::test]
async fn v2_round_trip_over_did_key() {
    let holder = holder();
    let builder = builder_v2(&holder)
        .with_credential(sd_jwt_envelope(&holder, &holder.did).await)
        .with_credential(jwt_envelope(&holder, &holder.did).await);
    let jwt = builder.sign(&holder.kid, &holder.signer).await.unwrap();
    assert!(is_vcdm2(&jwt).unwrap());

    let mut document = resolver([]).resolve_document(&holder.did).await.unwrap();
    document
        .insert_service(
            service(holder.did.join("#linked-vp").unwrap(), [url(PUBLISHED_URL)]).unwrap(),
        )
        .unwrap();
    let web = Web::default().serving(PUBLISHED_URL, 200, jwt.as_str());
    let client = client(web, did_key_validator());
    let reports = client.validate_document(&document, &options()).await;
    assert_eq!(reports.len(), 1);
    let LinkedPresentation::Vcdm2(decoded) = reports[0].result.as_ref().unwrap() else {
        panic!("a VCDM 2.0 presentation");
    };
    assert_eq!(decoded.presentation, builder.presentation());
    assert_eq!(decoded.header.typ.as_deref(), Some(PresentationV2::JWT_TYP));
    assert_eq!(decoded.claims, builder.jwt_claims());
    assert_eq!(decoded.claims.iss.as_deref(), Some(holder.did.as_str()));
    assert!(decoded.claims.aud.is_none());
    assert!(!decoded.claims.additional.contains_key("nonce"));
    assert!(!decoded.claims.additional.contains_key("vp"));
    assert_eq!(decoded.holder(), Some(&Uri::from(holder.did.clone())));
    let [sd_jwt, plain] = decoded.credentials.as_slice() else {
        panic!("two credentials in order");
    };
    // Every disclosure travels with the credential: the concealed `name` is read back.
    assert!(sd_jwt.as_sd_jwt().is_some());
    assert!(plain.as_jwt().is_some());
    for credential in [sd_jwt, plain] {
        assert_eq!(
            credential.credential().subject().unwrap().properties["name"],
            "Example LLC"
        );
    }

    // The validator picks the form from the token.
    let validated = did_key_validator()
        .validate_any(&jwt, &holder.did, &options())
        .await
        .unwrap();
    assert!(validated.as_vcdm2().is_some() && validated.as_vcdm11().is_none());
    assert_eq!(validated.holder(), Some(&Uri::from(holder.did.clone())));
}

#[tokio::test]
async fn each_form_is_refused_by_the_other_validator() {
    let holder = holder();
    let v1 = builder(&holder)
        .with_credential(credential(&holder, &holder.did).await)
        .sign(&holder.kid, &holder.signer)
        .await
        .unwrap();
    let v2 = builder_v2(&holder)
        .with_credential(jwt_envelope(&holder, &holder.did).await)
        .sign(&holder.kid, &holder.signer)
        .await
        .unwrap();
    assert!(!is_vcdm2(&v1).unwrap());
    assert!(is_vcdm2(&v2).unwrap());
    assert!(!is_vcdm2(&example_jwt()).unwrap());

    let validator = did_key_validator();
    let validated = validator
        .validate_any(&v1, &holder.did, &options())
        .await
        .unwrap();
    assert!(validated.as_vcdm11().is_some() && validated.as_vcdm2().is_none());
    assert_eq!(validated.holder(), Some(&Uri::from(holder.did.clone())));

    let error = validator
        .validate(&v2, &holder.did, &options())
        .await
        .unwrap_err();
    assert!(matches!(
        presentation_error(error),
        ValidationError::UnexpectedTyp { .. }
    ));
    let error = validator
        .validate_v2(&v1, &holder.did, &options())
        .await
        .unwrap_err();
    assert!(matches!(
        presentation_error(error),
        ValidationError::UnexpectedTyp { .. }
    ));
}

#[tokio::test]
async fn top_level_payload_with_the_vcdm_1_1_context_is_neither_form() {
    // The specification's "decoded JWT payload" example has no `vp` claim, so it is read as
    // VCDM 2.0, whose payload it is not: its credentials are JWTs, not envelopes.
    let flat: Jwt = vector("flat_jwt").trim().parse().unwrap();
    assert!(is_vcdm2(&flat).unwrap());
    assert!(decode_v2(&flat).is_err());
    let error = example_validator()
        .validate_any(&flat, &example_did(), &options())
        .await
        .unwrap_err();
    assert!(matches!(
        presentation_error(error),
        ValidationError::Credential(_)
    ));
}

#[tokio::test]
async fn v2_builder_refuses_a_key_of_another_did() {
    let holder = holder();
    let other = fixtures::holder();
    let error = builder_v2(&holder)
        .sign(&other.kid, &holder.signer)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        LinkedVpError::Validation(ValidationError::HolderMismatch { .. })
    ));
}

#[tokio::test]
async fn v2_holder_must_be_the_linking_did() {
    let holder = holder();
    let jwt = builder_v2(&holder)
        .with_credential(jwt_envelope(&holder, &holder.did).await)
        .sign(&holder.kid, &holder.signer)
        .await
        .unwrap();
    let other = fixtures::holder();
    let error = did_key_validator()
        .validate_v2(&jwt, &other.did, &options())
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        LinkedVpError::HolderMismatch { did, holder: found } if did == other.did && found == holder.did
    ));
}

#[tokio::test]
async fn v2_envelopes_fail_alone() {
    let holder = holder();
    let other = fixtures::holder();
    let jwt = builder_v2(&holder)
        .with_credential(jwt_envelope(&holder, &holder.did).await)
        .with_credential(EnvelopedVc::new("application/vc+jwt", "not-a-jwt").unwrap())
        // A credential about another subject: the holder must be the subject by default.
        .with_credential(jwt_envelope(&holder, &other.did).await)
        .sign(&holder.kid, &holder.signer)
        .await
        .unwrap();

    let decoded = decode_v2(&jwt).unwrap();
    assert_eq!(decoded.holder(), Some(&Uri::from(holder.did.clone())));
    assert!(decoded.credentials[0].is_ok());
    assert!(decoded.credentials[1].is_err());
    assert!(decoded.credentials[2].is_ok());

    let error = did_key_validator()
        .validate_v2(
            &jwt,
            &holder.did,
            &options().with_fail_fast(FailFast::AllErrors),
        )
        .await
        .unwrap_err();
    let errors = credential_errors(error);
    assert_eq!(
        errors.iter().map(|(index, _)| *index).collect::<Vec<_>>(),
        [1, 2]
    );

    // With any relationship between subject and holder, only the malformed envelope fails.
    let error = did_key_validator()
        .validate_v2(
            &jwt,
            &holder.did,
            &options()
                .with_fail_fast(FailFast::AllErrors)
                .with_subject_holder(SubjectHolderRelationship::Any),
        )
        .await
        .unwrap_err();
    let errors = credential_errors(error);
    assert_eq!(
        errors.iter().map(|(index, _)| *index).collect::<Vec<_>>(),
        [1]
    );
}
