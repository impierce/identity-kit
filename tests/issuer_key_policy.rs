//! `PolicyKeyResolver` and `IssuerPolicy` (ADR 0010): a verifier holds each Issuer to the key
//! resolution mechanisms and trust anchors its policy allows, so a token cannot pick the route
//! by carrying `x5c` or not (SD-JWT VC, Security Considerations: "A Verifier MUST ensure that
//! for any given Issuer, an attacker cannot influence the type of verification process
//! used").
//!
//! One key signs every token here: the leaf key of the x509-limbo chain in
//! `tests/x509-limbo/signer.json`, whose certificate names `example.com`. It reaches a
//! verifier two ways: in that chain (`x5c`), and as `key-1` in the key set that
//! `https://example.com` publishes (JWT VC Issuer Metadata, SD-JWT VC §3.5). Either way verifies
//! the signature; only the policy says which one counts for the Issuer.
#![cfg(all(feature = "jwks", feature = "x509"))]

mod common;

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use identity_kit::jose::{
    CertifiedSigner, DefaultVerifier, Jwk, JwsHeader, JwtClaims, encode_compact,
};
use identity_kit::resolver::{
    CompositeKeyResolver, IssuerKeyPolicy, IssuerPolicy, JwkResolver, JwksResolver,
    JwtValidationError, JwtValidationOptions, JwtValidator, KeyReference, KeyRequest,
    KeyResolutionError, KeyResolver, KeyRole, PolicyKeyResolver, PolicyRefusal, ResolvedKey,
    X509Resolver,
};
use serde_json::json;
use url::Url;

use common::Es256Signer;
use common::http::Web;

/// The Issuer the leaf certificate names.
const ISSUER: &str = "https://example.com";
const WELL_KNOWN: &str = "https://example.com/.well-known/jwt-vc-issuer";
/// Another Issuer, which the certificate does not name.
const PID: &str = "https://pid.example";
/// Inside the validity of every certificate of the chain (1970 to 2969).
const DEFAULT_TIME: i64 = 1_700_000_000;

/// A root no chain of these tests leads to (Let's Encrypt).
const ISRG_ROOT_X2: &str = "\
    MIICGzCCAaGgAwIBAgIQQdKd0XLq7qeAwSxs6S+HUjAKBggqhkjOPQQDAzBPMQswCQYDVQQGEwJVUzEpMCcGA1UE\
    ChMgSW50ZXJuZXQgU2VjdXJpdHkgUmVzZWFyY2ggR3JvdXAxFTATBgNVBAMTDElTUkcgUm9vdCBYMjAeFw0yMDA5\
    MDQwMDAwMDBaFw00MDA5MTcxNjAwMDBaME8xCzAJBgNVBAYTAlVTMSkwJwYDVQQKEyBJbnRlcm5ldCBTZWN1cml0\
    eSBSZXNlYXJjaCBHcm91cDEVMBMGA1UEAxMMSVNSRyBSb290IFgyMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEzZvV\
    n4CDCuwJSvMWSj5cz3es3mcFDR0HttwW+1qLFNvicWDEukWVEYmO6gbf9yoWHKS5xcUy4APgHoIYOIvXRdgKam7m\
    AHf7AlF9ItgKbppbd9/w+kHsOdx1ymgHDB/qo0IwQDAOBgNVHQ8BAf8EBAMCAQYwDwYDVR0TAQH/BAUwAwEB/zAd\
    BgNVHQ4EFgQUfEKWrt5LSDv6kviejM9ti6lyN5UwCgYIKoZIzj0EAwMDaAAwZQIwe3lORlCEwkSHRhtFcP9Ymd70\
    /aTSVaYgLXTWNLxBo1BfASdWtL4ndQavEi51mI38AjEAi/V3bNTIZargCyzuFJ0nN6T5U6VR5CmD1/iQMVtCnwr1\
    /q4AaOeMSQ+2b1tbFfLn";

#[derive(serde::Deserialize)]
struct Fixture {
    x5c: Vec<String>,
    trust_anchor: String,
    private_jwk: serde_json::Value,
}

/// The leaf key, two ways.
struct Keys {
    /// `[leaf, intermediate]`, DER.
    chain: Vec<Vec<u8>>,
    /// The root of the chain, DER.
    anchor: Vec<u8>,
    /// The leaf's public key.
    public: Jwk,
    /// Signs with the chain in `x5c`.
    certified: CertifiedSigner<Es256Signer>,
    /// Signs as `key-1` of the key set of `https://example.com`.
    in_key_set: Es256Signer,
}

fn keys() -> Keys {
    let fixture: Fixture = serde_json::from_str(include_str!("x509-limbo/signer.json")).unwrap();
    let chain: Vec<Vec<u8>> = fixture
        .x5c
        .iter()
        .map(|certificate| STANDARD.decode(certificate).unwrap())
        .collect();
    let d = common::decode(fixture.private_jwk["d"].as_str().unwrap());
    let signer = || Es256Signer {
        key: p256::ecdsa::SigningKey::from_slice(&d).unwrap(),
        kid: None,
    };
    let private: Jwk = serde_json::from_value(fixture.private_jwk.clone()).unwrap();
    Keys {
        anchor: STANDARD.decode(&fixture.trust_anchor).unwrap(),
        public: private.public(),
        certified: CertifiedSigner::new(signer(), chain.clone()),
        in_key_set: signer().with_kid("key-1"),
        chain,
    }
}

/// The key set `https://example.com` publishes, with the leaf key as `key-1`.
fn key_sets(keys: &Keys) -> Arc<JwksResolver<Web>> {
    let mut key = serde_json::to_value(&keys.public).unwrap();
    key["kid"] = json!("key-1");
    let web = Web::default().serve_json(
        WELL_KNOWN,
        json!({"issuer": ISSUER, "jwks": {"keys": [key]}}),
    );
    Arc::new(JwksResolver::new(web))
}

/// Validates the chain of these tests.
fn chains(keys: &Keys) -> Arc<X509Resolver> {
    Arc::new(X509Resolver::new([keys.anchor.clone()]).unwrap())
}

/// Validates no chain of these tests.
fn other_chains() -> X509Resolver {
    let root = STANDARD.decode(ISRG_ROOT_X2).unwrap();
    X509Resolver::new([root]).unwrap()
}

fn url(issuer: &str) -> Url {
    Url::parse(issuer).unwrap()
}

/// How a token names its key.
#[derive(Clone, Copy)]
enum Names {
    /// `x5c` only.
    Chain,
    /// `kid` only, in the key set of the `iss`.
    KeySet,
    /// `x5c` and `kid`.
    Both,
    /// The key itself, in `jwk`: a reference that names no Issuer.
    ByValue,
}

/// A JWT naming its key as `names` says, signed by the leaf key, with `iss`.
async fn token(keys: &Keys, names: Names, iss: Option<&str>) -> String {
    let mut claims = JwtClaims::new();
    claims.iss = iss.map(str::to_owned);
    claims.exp = Some(DEFAULT_TIME + 600);
    let payload = serde_json::to_vec(&claims).unwrap();
    let header = match names {
        Names::Chain => JwsHeader::for_signer(&keys.certified),
        Names::KeySet => JwsHeader::for_signer(&keys.in_key_set),
        Names::Both => JwsHeader::for_signer(&keys.certified).with_kid("key-1"),
        Names::ByValue => {
            let mut header = JwsHeader::for_signer(&keys.in_key_set);
            header.kid = None;
            header.jwk = Some(keys.public.clone());
            header
        }
    }
    .with_typ("JWT");
    encode_compact(&header, &payload, &keys.in_key_set)
        .await
        .unwrap()
}

fn options() -> JwtValidationOptions {
    JwtValidationOptions::new().at(DEFAULT_TIME)
}

/// The reference a token validated through, or why it did not.
async fn validate<R: KeyResolver>(
    resolver: R,
    token: &str,
) -> Result<KeyReference, JwtValidationError> {
    let validator = JwtValidator::new(resolver, DefaultVerifier);
    let validated = validator.validate(token, &options()).await?;
    Ok(validated.key_reference)
}

/// What the policy refused, when `error` is a refusal of the reference `key`.
fn refusal(error: &JwtValidationError) -> Option<(&KeyReference, &PolicyRefusal)> {
    match error {
        JwtValidationError::KeyResolution {
            key,
            source: KeyResolutionError::Refused(refusal),
        } => Some((key, refusal)),
        _ => None,
    }
}

fn is_chain(reference: &KeyReference) -> bool {
    matches!(reference, KeyReference::X509Chain(_))
}

fn is_key_set(reference: &KeyReference) -> bool {
    matches!(reference, KeyReference::Jwks { .. })
}

// ---------------------------------------------------------------------------------------------
// The route is the verifier's, not the token's
// ---------------------------------------------------------------------------------------------

/// Without a policy, a verifier with both resolvers accepts an Issuer through whichever the
/// token picks: the gap ADR 0010 closes, kept as it is for a verifier that does not opt in.
#[tokio::test]
async fn without_a_policy_the_token_picks_the_mechanism() {
    let keys = keys();
    let both = || {
        CompositeKeyResolver::new()
            .with(chains(&keys))
            .with(key_sets(&keys))
    };
    let chain = token(&keys, Names::Chain, Some(ISSUER)).await;
    assert!(is_chain(&validate(both(), &chain).await.unwrap()));
    let key_set = token(&keys, Names::KeySet, Some(ISSUER)).await;
    assert!(is_key_set(&validate(both(), &key_set).await.unwrap()));
}

/// An Issuer held to its key set is not accepted through a certificate chain for its host
/// name, under a trust anchor the verifier configures; a token that also names its key in
/// the key set validates through the key set.
#[tokio::test]
async fn an_issuer_held_to_its_key_set_is_not_accepted_through_a_chain() {
    let keys = keys();
    let resolver = || {
        PolicyKeyResolver::new(
            IssuerPolicy::new()
                .with_key_set(url(ISSUER), key_sets(&keys))
                .with_chains(url(PID), chains(&keys)),
        )
    };

    let chain = token(&keys, Names::Chain, Some(ISSUER)).await;
    let error = validate(resolver(), &chain).await.unwrap_err();
    let (key, refused) = refusal(&error).unwrap_or_else(|| panic!("{error:?}"));
    assert!(is_chain(key));
    assert_eq!(
        refused.reason(),
        "an `x5c` chain for `https://example.com`, which it holds to others"
    );
    assert_eq!(
        error.to_string(),
        "resolving key `x5c` chain of 2 certificates: the key resolution policy refuses an \
         `x5c` chain for `https://example.com`, which it holds to others",
    );

    let key_set = token(&keys, Names::KeySet, Some(ISSUER)).await;
    assert!(is_key_set(&validate(resolver(), &key_set).await.unwrap()));
    // The chain comes first among the references of the token, and is passed over.
    let both = token(&keys, Names::Both, Some(ISSUER)).await;
    assert!(is_key_set(&validate(resolver(), &both).await.unwrap()));

    // When no reference resolves, the refusal explains it, not the reference after it that
    // the allowed resolver does not handle.
    let unresolving =
        PolicyKeyResolver::new(IssuerPolicy::new().with_key_set(url(ISSUER), JwkResolver));
    let error = validate(unresolving, &both).await.unwrap_err();
    let (key, _) = refusal(&error).unwrap_or_else(|| panic!("{error:?}"));
    assert!(is_chain(key));
}

/// The reverse: an Issuer held to certificate chains is not accepted through its key set.
#[tokio::test]
async fn an_issuer_held_to_chains_is_not_accepted_through_its_key_set() {
    let keys = keys();
    let resolver = || {
        PolicyKeyResolver::new(
            IssuerPolicy::new()
                .with_chains(url(ISSUER), chains(&keys))
                .with_key_set(url(PID), key_sets(&keys)),
        )
    };

    let key_set = token(&keys, Names::KeySet, Some(ISSUER)).await;
    let error = validate(resolver(), &key_set).await.unwrap_err();
    let (key, refused) = refusal(&error).unwrap_or_else(|| panic!("{error:?}"));
    assert!(is_key_set(key));
    assert_eq!(
        refused.reason(),
        "its key set for `https://example.com`, which it holds to others"
    );

    let chain = token(&keys, Names::Chain, Some(ISSUER)).await;
    assert!(is_chain(&validate(resolver(), &chain).await.unwrap()));
    let both = token(&keys, Names::Both, Some(ISSUER)).await;
    assert!(is_chain(&validate(resolver(), &both).await.unwrap()));
}

/// A trust anchor the verifier configures for one Issuer does not speak for another: each
/// Issuer's chains are validated by the resolver of its entry, under its anchors only.
#[tokio::test]
async fn a_trust_anchor_speaks_only_for_the_issuers_it_is_configured_for() {
    let keys = keys();
    let resolver = PolicyKeyResolver::new(
        IssuerPolicy::new()
            .with_chains(url(ISSUER), other_chains())
            .with_chains(url(PID), chains(&keys)),
    );
    let chain = token(&keys, Names::Chain, Some(ISSUER)).await;
    let error = validate(resolver, &chain).await.unwrap_err();
    // Allowed by the policy, and refused by the resolver it allows: the chain does not lead
    // to the anchor of `https://example.com`.
    assert!(
        matches!(
            &error,
            JwtValidationError::KeyResolution { key, source: KeyResolutionError::Failed(_) }
                if is_chain(key)
        ),
        "{error:?}"
    );

    // One resolver shared by two Issuers.
    let shared = chains(&keys);
    let resolver = PolicyKeyResolver::new(
        IssuerPolicy::new()
            .with_chains(url(ISSUER), Arc::clone(&shared))
            .with_chains(url(PID), shared),
    );
    assert!(is_chain(&validate(resolver, &chain).await.unwrap()));
}

/// A pinned certificate is trusted by the resolver that pins it, so it speaks for the Issuers
/// whose entries hold that resolver (#197): pinned for `https://example.com`, the leaf
/// validates that Issuer's chain without a trust anchor, and pinned for `https://pid.example`
/// only, it does not.
#[tokio::test]
async fn a_pinned_certificate_speaks_only_for_the_issuers_it_is_configured_for() {
    let keys = keys();
    let pinned = || {
        X509Resolver::new(Vec::<Vec<u8>>::new())
            .unwrap()
            .with_pinned([keys.chain[0].clone()])
            .unwrap()
    };
    let chain = token(&keys, Names::Chain, Some(ISSUER)).await;

    let resolver = PolicyKeyResolver::new(IssuerPolicy::new().with_chains(url(ISSUER), pinned()));
    assert!(is_chain(&validate(resolver, &chain).await.unwrap()));

    let resolver = PolicyKeyResolver::new(
        IssuerPolicy::new()
            .with_chains(url(ISSUER), other_chains())
            .with_chains(url(PID), pinned()),
    );
    let error = validate(resolver, &chain).await.unwrap_err();
    assert!(
        matches!(
            &error,
            JwtValidationError::KeyResolution { key, source: KeyResolutionError::Failed(_) }
                if is_chain(key)
        ),
        "{error:?}"
    );
}

/// An Issuer is looked up as its URL: a spelling that a URL parser rewrites is refused, not
/// sent to the fallback, where the key set of the Issuer it names would still bind it.
#[tokio::test]
async fn an_issuer_is_looked_up_as_the_url_it_is_written_as() {
    let keys = keys();
    let resolver = || {
        PolicyKeyResolver::new(
            IssuerPolicy::new()
                .with_chains(url(ISSUER), chains(&keys))
                .with_fallback(key_sets(&keys)),
        )
    };

    // Without the check, `https://EXAMPLE.com` would miss the entry, and the fallback would
    // resolve `key-1` from the key set of `https://example.com`, which binds it.
    for spelling in [
        "https://EXAMPLE.com",
        "https://example.com:443",
        "https://example.%63om",
    ] {
        let key_set = token(&keys, Names::KeySet, Some(spelling)).await;
        let error = validate(resolver(), &key_set).await.unwrap_err();
        let (_, refused) = refusal(&error).unwrap_or_else(|| panic!("{spelling}: {error:?}"));
        assert!(
            refused.reason().contains("which is not written as its URL"),
            "{spelling}: {refused}"
        );
    }

    // With or without the `/` of its empty path, it is one Issuer.
    for spelling in ["https://example.com", "https://example.com/"] {
        let key_set = token(&keys, Names::KeySet, Some(spelling)).await;
        let error = validate(resolver(), &key_set).await.unwrap_err();
        assert!(refusal(&error).is_some(), "{spelling}: {error:?}");
        let chain = token(&keys, Names::Chain, Some(spelling)).await;
        assert!(is_chain(&validate(resolver(), &chain).await.unwrap()));
    }
}

/// An Issuer the policy does not list goes to the fallback, which refuses by default.
#[tokio::test]
async fn an_issuer_the_policy_does_not_list_goes_to_the_fallback() {
    let keys = keys();
    let listing_another = || IssuerPolicy::new().with_key_set(url(PID), key_sets(&keys));
    let chain = token(&keys, Names::Chain, Some(ISSUER)).await;

    let error = validate(PolicyKeyResolver::new(listing_another()), &chain)
        .await
        .unwrap_err();
    let (_, refused) = refusal(&error).unwrap_or_else(|| panic!("{error:?}"));
    assert_eq!(
        refused.reason(),
        "`x5c` chain of 2 certificates for `https://example.com`, which it does not list"
    );

    let falling_back = listing_another().with_fallback(chains(&keys));
    let reference = validate(PolicyKeyResolver::new(falling_back), &chain)
        .await
        .unwrap();
    assert!(is_chain(&reference));
}

// ---------------------------------------------------------------------------------------------
// Tokens without an Issuer, and holder keys
// ---------------------------------------------------------------------------------------------

/// A token without `iss` is placed by the DNS names of its leaf certificate: the one listed
/// Issuer whose host it names, if that Issuer is held to chains.
#[tokio::test]
async fn a_token_without_an_issuer_is_placed_by_its_certificate() {
    let keys = keys();
    let anonymous = token(&keys, Names::Chain, None).await;
    let validated = |policy: IssuerPolicy| validate(PolicyKeyResolver::new(policy), &anonymous);

    // The certificate names `https://example.com`, held to chains.
    let held_to_chains = IssuerPolicy::new()
        .with_chains(url(ISSUER), chains(&keys))
        .with_key_set(url(PID), key_sets(&keys));
    assert!(is_chain(&validated(held_to_chains).await.unwrap()));

    // The certificate names an Issuer held to its key set: refused, whatever the fallback.
    let held_to_key_set = IssuerPolicy::new()
        .with_key_set(url(ISSUER), key_sets(&keys))
        .with_fallback(chains(&keys));
    let error = validated(held_to_key_set).await.unwrap_err();
    let (_, refused) = refusal(&error).unwrap_or_else(|| panic!("{error:?}"));
    assert_eq!(
        refused.reason(),
        "an `x5c` chain naming `https://example.com/`, which it does not hold to chains"
    );

    // The certificate names two listed Issuers: nothing but the certificate would choose.
    let two = IssuerPolicy::new()
        .with_chains(url(ISSUER), chains(&keys))
        .with_chains(url("https://example.com/other"), chains(&keys));
    let error = validated(two).await.unwrap_err();
    let (_, refused) = refusal(&error).unwrap_or_else(|| panic!("{error:?}"));
    assert!(refused.reason().contains("names both"), "{refused}");

    // The certificate names no listed Issuer: the fallback decides.
    let unlisted = || IssuerPolicy::new().with_chains(url(PID), chains(&keys));
    let error = validated(unlisted()).await.unwrap_err();
    assert!(refusal(&error).is_some(), "{error:?}");
    let reference = validated(unlisted().with_fallback(chains(&keys)))
        .await
        .unwrap();
    assert!(is_chain(&reference));
}

/// Without an Issuer, any reference but a chain goes to the fallback, and is refused without
/// one.
#[tokio::test]
async fn without_an_issuer_other_references_go_to_the_fallback() {
    let keys = keys();
    let reference = KeyReference::Jwk(Box::new(keys.public.clone()));
    let request = KeyRequest::new(&reference, KeyRole::Issuer, DEFAULT_TIME);
    let policy = || IssuerPolicy::new().with_key_set(url(ISSUER), key_sets(&keys));

    let refused = PolicyKeyResolver::new(policy())
        .resolve_key_for(&request)
        .await
        .unwrap_err();
    assert!(
        matches!(refused, KeyResolutionError::Refused(_)),
        "{refused:?}"
    );
    let resolved = PolicyKeyResolver::new(policy().with_fallback(JwkResolver))
        .resolve_key_for(&request)
        .await
        .unwrap();
    assert_eq!(resolved.key(), &keys.public);
}

/// A request made without a validation time is made at the current one.
#[tokio::test]
async fn a_request_without_a_time_is_made_at_the_current_one() {
    struct Recording(std::sync::Mutex<Option<i64>>);
    impl IssuerKeyPolicy for Recording {
        fn resolver_for(
            &self,
            request: &KeyRequest<'_>,
        ) -> Result<&dyn KeyResolver, PolicyRefusal> {
            *self.0.lock().unwrap() = Some(request.now);
            Ok(&JwkResolver)
        }
    }
    let unix_now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    let keys = keys();
    let reference = KeyReference::Jwk(Box::new(keys.public.clone()));
    let resolver = PolicyKeyResolver::new(Recording(std::sync::Mutex::new(None)));

    let before = unix_now();
    let key = resolver
        .resolve_key(&reference, KeyRole::Issuer)
        .await
        .unwrap();
    let after = unix_now();
    assert_eq!(key, keys.public);
    let now = resolver.policy().0.lock().unwrap().unwrap();
    assert!(
        (before..=after).contains(&u64::try_from(now).unwrap()),
        "{before} <= {now} <= {after}"
    );
}

/// Holder keys go to the resolver for subject keys, whatever the Issuer, and are refused
/// without one.
#[tokio::test]
async fn holder_keys_go_to_the_resolver_for_subject_keys() {
    let keys = keys();
    let reference = KeyReference::Jwk(Box::new(keys.public.clone()));
    let holder =
        KeyRequest::new(&reference, KeyRole::Subject, DEFAULT_TIME).with_issuer(Some(ISSUER));
    let policy = || IssuerPolicy::new().with_key_set(url(ISSUER), key_sets(&keys));

    let error = PolicyKeyResolver::new(policy())
        .resolve_key_for(&holder)
        .await
        .unwrap_err();
    let KeyResolutionError::Refused(refused) = &error else {
        panic!("{error:?}");
    };
    assert!(refused.reason().ends_with("as a holder key"), "{refused}");

    let resolver = PolicyKeyResolver::new(policy().with_subject_keys(JwkResolver));
    assert_eq!(
        resolver.resolve_key_for(&holder).await.unwrap().key(),
        &keys.public
    );
}

/// A DID Issuer is held to the verification methods of its DID document: any other reference
/// is refused.
#[tokio::test]
async fn a_did_issuer_is_held_to_its_did_document() {
    let keys = keys();
    let did = identity_kit::did::Did::parse("did:example:issuer").unwrap();
    let policy = IssuerPolicy::new().with_did(&did, JwkResolver);
    let chain = KeyReference::X509Chain(keys.chain.clone());
    let request = KeyRequest::new(&chain, KeyRole::Issuer, DEFAULT_TIME)
        .with_issuer(Some("did:example:issuer"));
    let Err(refused) = policy.resolver_for(&request) else {
        panic!("a chain for a DID Issuer");
    };
    assert_eq!(
        refused.reason(),
        "`x5c` chain of 2 certificates for `did:example:issuer`, which it holds to others"
    );

    let method = KeyReference::DidUrl("did:example:issuer#key-1".parse().unwrap());
    let request = KeyRequest::new(&method, KeyRole::Issuer, DEFAULT_TIME)
        .with_issuer(Some("did:example:issuer"));
    assert!(policy.resolver_for(&request).is_ok());

    // Without an Issuer, a verification method is held to the entry of its DID.
    let without = KeyRequest::new(&method, KeyRole::Issuer, DEFAULT_TIME);
    assert!(policy.resolver_for(&without).is_ok());
    let other = KeyReference::DidUrl("did:example:other#key-1".parse().unwrap());
    let Err(refused) = policy.resolver_for(&KeyRequest::new(&other, KeyRole::Issuer, 0)) else {
        panic!("an unlisted DID without a fallback");
    };
    assert_eq!(
        refused.reason(),
        "did:example:other#key-1 for `did:example:other`, which it does not list"
    );
}

// ---------------------------------------------------------------------------------------------
// Wrappers
// ---------------------------------------------------------------------------------------------

/// A resolver that wraps another one and forwards everything but
/// [`KeyResolver::resolve_key_for`], as one written before it would.
struct Unforwarding<R>(R);

#[async_trait::async_trait]
impl<R: KeyResolver> KeyResolver for Unforwarding<R> {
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

    async fn resolve_key_and_path_at(
        &self,
        key: &KeyReference,
        role: KeyRole,
        now: i64,
    ) -> Result<ResolvedKey, KeyResolutionError> {
        self.0.resolve_key_and_path_at(key, role, now).await
    }
}

/// The Issuer reaches the policy through the wrappers of the crate. Behind a wrapper that
/// does not forward it, the policy goes by the Issuer the reference names: a listed Issuer
/// keeps its rules, and a reference that names none reaches the fallback.
#[tokio::test]
async fn the_issuer_reaches_the_policy_through_wrappers() {
    let keys = keys();
    // `https://example.com` through its key set; anything else by value, as for self-issued
    // tokens.
    let policy = || {
        PolicyKeyResolver::new(
            IssuerPolicy::new()
                .with_key_set(url(ISSUER), key_sets(&keys))
                .with_fallback(JwkResolver),
        )
    };
    // A key by value names no Issuer: only the `iss` of the token tells the policy that it
    // is `https://example.com`'s, which is not held to keys by value.
    let by_value = token(&keys, Names::ByValue, Some(ISSUER)).await;
    for error in [
        validate(Arc::new(policy()), &by_value).await.unwrap_err(),
        validate(Box::new(policy()), &by_value).await.unwrap_err(),
        validate(CompositeKeyResolver::new().with(policy()), &by_value)
            .await
            .unwrap_err(),
    ] {
        let (key, _) = refusal(&error).unwrap_or_else(|| panic!("{error:?}"));
        assert!(matches!(key, KeyReference::Jwk(_)));
    }
    // Without the Issuer, the fallback resolves it, and only the binding to `iss` refuses it.
    let error = validate(Unforwarding(policy()), &by_value)
        .await
        .unwrap_err();
    assert!(
        matches!(error, JwtValidationError::KeyNotIssuers { .. }),
        "{error:?}"
    );

    // A refusal ends the search of a composite: the resolvers after the policy are not asked.
    let chain = token(&keys, Names::Chain, Some(ISSUER)).await;
    let composite = CompositeKeyResolver::new()
        .with(policy())
        .with(chains(&keys));
    let error = validate(composite, &chain).await.unwrap_err();
    assert!(refusal(&error).is_some(), "{error:?}");

    // A key set names its Issuer, so behind the wrapper its Issuer keeps its rules: allowed
    // when it is held to its key set, refused when it is held to chains, even with a fallback
    // that resolves key sets.
    let key_set = token(&keys, Names::KeySet, Some(ISSUER)).await;
    let reference = validate(Unforwarding(policy()), &key_set).await.unwrap();
    assert!(is_key_set(&reference));
    let held_to_chains = PolicyKeyResolver::new(
        IssuerPolicy::new()
            .with_chains(url(ISSUER), chains(&keys))
            .with_fallback(key_sets(&keys)),
    );
    let error = validate(Unforwarding(held_to_chains), &key_set)
        .await
        .unwrap_err();
    let (_, refused) = refusal(&error).unwrap_or_else(|| panic!("{error:?}"));
    assert_eq!(
        refused.reason(),
        "its key set for `https://example.com/`, which it holds to others"
    );
}

/// The methods that carry no request ask the policy without an Issuer.
#[tokio::test]
async fn requests_without_an_issuer_ask_the_policy_without_one() {
    let keys = keys();
    let resolver = PolicyKeyResolver::new(
        IssuerPolicy::new()
            .with_chains(url(ISSUER), chains(&keys))
            .with_subject_keys(JwkResolver),
    );
    let chain = KeyReference::X509Chain(keys.chain.clone());
    // Placed by its certificate.
    assert_eq!(
        resolver
            .resolve_key_at(&chain, KeyRole::Issuer, DEFAULT_TIME)
            .await
            .unwrap(),
        keys.public
    );
    let path = resolver
        .resolve_key_and_path_at(&chain, KeyRole::Issuer, DEFAULT_TIME)
        .await
        .unwrap();
    assert!(path.issuer_path().is_some());
    let by_value = KeyReference::Jwk(Box::new(keys.public.clone()));
    assert_eq!(
        resolver
            .resolve_key(&by_value, KeyRole::Subject)
            .await
            .unwrap(),
        keys.public
    );
    assert!(matches!(
        resolver.resolve_key(&by_value, KeyRole::Issuer).await,
        Err(KeyResolutionError::Refused(_))
    ));
    assert!(format!("{:?}", resolver.policy()).contains("chains"));
}

// ---------------------------------------------------------------------------------------------
// Every validator that resolves a key from a token
// ---------------------------------------------------------------------------------------------

/// A policy holding `https://example.com` to its key set.
#[cfg(feature = "vc")]
fn key_set_only(keys: &Keys) -> PolicyKeyResolver<IssuerPolicy> {
    PolicyKeyResolver::new(IssuerPolicy::new().with_key_set(url(ISSUER), key_sets(keys)))
}

#[cfg(feature = "vc")]
mod vc {
    use identity_kit::did::Uri;
    use identity_kit::vc::validation::{
        CredentialValidationOptions, JwtCredentialValidator, TimeOptions, ValidationError,
    };
    use identity_kit::vc::{CredentialV2, Jwt, Subject, Timestamp};

    use super::*;

    /// A VCDM 2.0 credential by `https://example.com` about `subject`, signed with the chain.
    pub(super) async fn credential(keys: &Keys, subject: &str) -> Jwt {
        let credential = CredentialV2::new(
            Uri::parse(ISSUER).unwrap(),
            Subject::new(Uri::parse(subject).unwrap()),
        );
        let header = JwsHeader::for_signer(&keys.certified).with_typ(CredentialV2::JWT_TYP);
        Jwt::sign(&header, &credential.to_jwt_claims(), &keys.certified)
            .await
            .unwrap()
    }

    pub(super) fn is_refused(error: &ValidationError) -> bool {
        matches!(
            error,
            ValidationError::KeyResolution {
                key,
                source: KeyResolutionError::Refused(_),
            } if matches!(**key, KeyReference::X509Chain(_))
        )
    }

    #[tokio::test]
    async fn the_credential_validator_applies_the_policy() {
        let keys = keys();
        let jwt = credential(&keys, "did:example:subject").await;
        let options = CredentialValidationOptions::new().with_time(TimeOptions::at(
            Timestamp::from_unix_seconds(DEFAULT_TIME).unwrap(),
        ));

        let error = JwtCredentialValidator::new(key_set_only(&keys), DefaultVerifier)
            .validate_v2(&jwt, &options)
            .await
            .unwrap_err();
        assert!(is_refused(&error), "{error:?}");
        assert!(
            JwtCredentialValidator::new(chains(&keys), DefaultVerifier)
                .validate_v2(&jwt, &options)
                .await
                .is_ok()
        );
    }
}

#[cfg(all(feature = "vc", feature = "did-key", feature = "did-jwk"))]
mod presentation {
    use identity_kit::vc::validation::{
        CredentialValidationOptions, JwtPresentationValidator, PresentationValidationOptions,
        TimeOptions,
    };
    use identity_kit::vc::{EnvelopedVc, Jwt, PresentationV2, Timestamp};

    use super::*;
    use common::fixtures::{AUDIENCE, NONCE, holder, now, resolver};

    /// The credential of a presentation is held to the policy; the holder's own key goes to
    /// the resolver for subject keys.
    #[tokio::test]
    async fn the_presentation_validator_applies_the_policy() {
        let keys = keys();
        let holder = holder();
        let presentation = PresentationV2::new()
            .with_holder(&holder.did)
            .with_credential(EnvelopedVc::from_jwt(
                &vc::credential(&keys, holder.did.as_str()).await,
            ));
        let claims = presentation
            .to_jwt_claims()
            .with_aud(AUDIENCE)
            .with_claim("nonce", NONCE)
            .with_iat("2024-01-01T00:00:00Z".parse::<Timestamp>().unwrap())
            .with_exp("2026-01-01T00:00:00Z".parse::<Timestamp>().unwrap());
        let header = JwsHeader::new(identity_kit::jose::JwsAlgorithm::ES256)
            .with_kid(holder.kid.as_str())
            .with_typ(PresentationV2::JWT_TYP);
        let jwt = Jwt::sign(&header, &claims, &holder.signer).await.unwrap();
        let options = PresentationValidationOptions::new()
            .with_time(TimeOptions::at(now()))
            .with_audience(AUDIENCE)
            .with_nonce(NONCE)
            .with_credentials(CredentialValidationOptions::new().with_time(TimeOptions::at(now())));

        let policy = PolicyKeyResolver::new(
            IssuerPolicy::new()
                .with_key_set(url(ISSUER), key_sets(&keys))
                .with_subject_keys(resolver()),
        );
        let error = JwtPresentationValidator::new(policy, DefaultVerifier)
            .validate_v2(&jwt, &options)
            .await
            .unwrap_err();
        assert!(error.presentation.is_none(), "{error:?}");
        assert!(vc::is_refused(&error.credentials[&0]), "{error:?}");

        let trusting = CompositeKeyResolver::new()
            .with(resolver())
            .with(chains(&keys));
        let result = JwtPresentationValidator::new(trusting, DefaultVerifier)
            .validate_v2(&jwt, &options)
            .await;
        assert!(result.is_ok(), "{result:?}");
    }
}

#[cfg(feature = "sd-jwt")]
mod sd_jwt_vc {
    use identity_kit::sd_jwt_vc::validation::{SdJwtValidationError, SdJwtValidationOptions};
    use identity_kit::sd_jwt_vc::{SdJwtCredentialValidator, SdJwtVcBuilder};
    use identity_kit::vc::Timestamp;
    use identity_kit::vc::validation::TimeOptions;

    use super::*;

    /// With or without `iss`, an SD-JWT VC under a chain naming an Issuer held to its key set
    /// is refused.
    #[tokio::test]
    async fn the_sd_jwt_vc_validator_applies_the_policy() {
        let keys = keys();
        let now = Timestamp::from_unix_seconds(DEFAULT_TIME).unwrap();
        let options = SdJwtValidationOptions::new().with_time(TimeOptions::at(now));
        let builder = || {
            SdJwtVcBuilder::new("urn:eudi:pid:1")
                .with_issued_at(now)
                .with_claim("given_name", "Erika")
                .conceal(["given_name"])
        };
        for credential in [
            builder().sign(&keys.certified).await.unwrap(),
            builder()
                .with_issuer(ISSUER)
                .sign(&keys.certified)
                .await
                .unwrap(),
        ] {
            let iss = credential.claims().iss.clone();
            let error = SdJwtCredentialValidator::new(key_set_only(&keys), DefaultVerifier)
                .validate_credential(credential.clone(), &options)
                .await
                .unwrap_err();
            assert!(
                matches!(&error, SdJwtValidationError::Validation(error) if vc_refused(error)),
                "{iss:?}: {error:?}"
            );
            assert!(
                SdJwtCredentialValidator::new(chains(&keys), DefaultVerifier)
                    .validate_credential(credential, &options)
                    .await
                    .is_ok(),
                "{iss:?}"
            );
        }
    }

    fn vc_refused(error: &identity_kit::vc::validation::ValidationError) -> bool {
        super::vc::is_refused(error)
    }
}

#[cfg(feature = "status-list")]
mod status_list {
    use identity_kit::methods::web::HttpResponse;
    use identity_kit::status_list::{
        Status, StatusList, StatusListCheck, StatusListRef, StatusListToken,
    };
    use identity_kit::vc::Timestamp;
    use identity_kit::vc::validation::{
        CredentialStatus, StatusCheck as _, StatusError, TimeOptions,
    };

    use super::*;

    const URI: &str = "https://example.com/statuslists/1";

    /// A Status List Token without `iss`, under a chain naming an Issuer held to its key set.
    #[tokio::test]
    async fn the_status_list_check_applies_the_policy() {
        let keys = keys();
        let issued_at = Timestamp::from_unix_seconds(DEFAULT_TIME).unwrap();
        let token = StatusListToken::new(URI, issued_at, StatusList::new(1, 8).unwrap())
            .sign(&keys.certified)
            .await
            .unwrap();
        let serving = || Web::default().with(URI, HttpResponse::new(200, token.as_str()));
        let status = Status::status_list(StatusListRef::new(URI, 0));
        let at = TimeOptions::at(Timestamp::from_unix_seconds(DEFAULT_TIME + 60).unwrap());

        let check = StatusListCheck::new(serving(), key_set_only(&keys), DefaultVerifier);
        let result = check
            .check(CredentialStatus::StatusClaim(&status), at)
            .await;
        assert!(
            matches!(
                &result,
                Err(StatusError::UnresolvedKey {
                    source: KeyResolutionError::Refused(_),
                    ..
                })
            ),
            "{result:?}"
        );
        let check = StatusListCheck::new(serving(), chains(&keys), DefaultVerifier);
        check
            .check(CredentialStatus::StatusClaim(&status), at)
            .await
            .unwrap();
    }
}
