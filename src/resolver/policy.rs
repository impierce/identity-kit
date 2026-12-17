//! `IssuerKeyPolicy`, `PolicyKeyResolver` and `IssuerPolicy`: holding each Issuer to the key
//! resolution mechanisms and trust anchors the verifier allows (ADR 0010).

use core::fmt;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use url::Url;

use super::{KeyReference, KeyRequest, KeyResolutionError, KeyResolver, KeyRole, ResolvedKey};
use crate::did::Did;
use crate::jose::Jwk;

/// Which [`KeyResolver`] may resolve a reference, given the Issuer of the token that makes it
/// (ADR 0010).
///
/// A token can carry the inputs of more than one key resolution mechanism: an `x5c` chain
/// next to a `kid` and an HTTPS `iss`, say. SD-JWT VC (Security Considerations) requires that
/// "for any given Issuer, an attacker cannot influence the type of verification process
/// used", and validates a chain "against a trust anchor permitted for the Issuer according to
/// policy". A policy states that: for each reference, the resolver allowed to resolve it for
/// the Issuer the token claims, or a refusal. [`PolicyKeyResolver`] applies it, and the
/// validators pass over a refused reference to the next one the token makes.
///
/// [`IssuerPolicy`] is a table of Issuers and the mechanisms each is held to; an application
/// implements this trait to decide over its own configuration instead.
///
/// # Examples
///
/// ```
/// use identity_kit::resolver::{
///     IssuerKeyPolicy, JwkResolver, KeyReference, KeyRequest, KeyResolver, PolicyRefusal,
/// };
///
/// /// Keys by value, and only for tokens that claim no Issuer.
/// struct SelfIssuedOnly(JwkResolver);
///
/// impl IssuerKeyPolicy for SelfIssuedOnly {
///     fn resolver_for(&self, request: &KeyRequest<'_>) -> Result<&dyn KeyResolver, PolicyRefusal> {
///         match (request.issuer, request.key) {
///             (None, KeyReference::Jwk(_)) => Ok(&self.0),
///             _ => Err(PolicyRefusal::new(format!("{} is not self-issued", request.key))),
///         }
///     }
/// }
/// ```
pub trait IssuerKeyPolicy: Send + Sync {
    /// The resolver allowed to resolve the reference of `request` for its Issuer.
    ///
    /// The Issuer is the `iss` of the token as the token writes it, or `None` for a token
    /// without one and for a call that carries none ([`KeyResolver::resolve_key_at`], or a
    /// wrapper that does not forward [`KeyResolver::resolve_key_for`]). Without one, a policy
    /// goes by the Issuer the reference names, if it names one: [`IssuerPolicy`] holds a key
    /// set to the entry of its Issuer URL, a verification method to the entry of its DID and a
    /// chain to the entry its certificate names, and refuses anything else unless it has a
    /// fallback.
    ///
    /// # Errors
    ///
    /// A [`PolicyRefusal`] saying why the reference may not be resolved for this Issuer.
    fn resolver_for(&self, request: &KeyRequest<'_>) -> Result<&dyn KeyResolver, PolicyRefusal>;
}

/// Why an [`IssuerKeyPolicy`] does not allow a reference for an Issuer, carried by
/// [`KeyResolutionError::Refused`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the key resolution policy refuses {reason}")]
pub struct PolicyRefusal {
    reason: String,
}

impl PolicyRefusal {
    /// A refusal for `reason`, which completes "the key resolution policy refuses …": "an
    /// `x5c` chain for `https://issuer.example/`", say.
    pub fn new(reason: impl fmt::Display) -> Self {
        Self {
            reason: reason.to_string(),
        }
    }

    /// What the policy refuses.
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

/// A [`KeyResolver`] that resolves each reference with the resolver its [`IssuerKeyPolicy`]
/// allows for the Issuer of the token, and refuses the others
/// ([`KeyResolutionError::Refused`]).
///
/// Hand it to the validators in place of the resolver it holds: each of them asks it through
/// [`KeyResolver::resolve_key_for`], with the `iss` of the token. A validator passes over a
/// refused reference to the next one the token makes, so a token from an Issuer held to its
/// key set that carries an `x5c` chain next to a `kid` validates through the key set, and one
/// that carries only the chain is refused.
///
/// The methods without a [`KeyRequest`] ask the policy with no Issuer. Put the policy
/// outermost: a [`CompositeKeyResolver`](super::CompositeKeyResolver) inside it resolves only
/// what the policy hands it, while in a composite around it, a resolver tried before the
/// policy answers without the policy being asked.
///
/// # Examples
///
/// ```
/// use identity_kit::jose::Jwk;
/// use identity_kit::resolver::{
///     IssuerPolicy, JwkResolver, KeyReference, KeyRequest, KeyResolutionError, KeyResolver,
///     KeyRole, PolicyKeyResolver,
/// };
///
/// # tokio::runtime::Builder::new_current_thread().build()?.block_on(async {
/// // Keys by value for holders; every Issuer refused, as none is listed.
/// let resolver = PolicyKeyResolver::new(IssuerPolicy::new().with_subject_keys(JwkResolver));
///
/// // RFC 8037 Appendix A.2.
/// let key: Jwk = serde_json::from_str(
///     r#"{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#,
/// )?;
/// let reference = KeyReference::Jwk(Box::new(key.clone()));
///
/// let holder = KeyRequest::new(&reference, KeyRole::Subject, 0);
/// assert_eq!(resolver.resolve_key_for(&holder).await?.key(), &key);
///
/// let issuer = KeyRequest::new(&reference, KeyRole::Issuer, 0)
///     .with_issuer(Some("https://issuer.example"));
/// assert!(matches!(
///     resolver.resolve_key_for(&issuer).await,
///     Err(KeyResolutionError::Refused(_))
/// ));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// # })?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone, Default)]
pub struct PolicyKeyResolver<P> {
    policy: P,
}

impl<P: IssuerKeyPolicy> PolicyKeyResolver<P> {
    /// A resolver that applies `policy`.
    pub fn new(policy: P) -> Self {
        Self { policy }
    }

    /// The policy it applies.
    pub fn policy(&self) -> &P {
        &self.policy
    }

    /// The resolver the policy allows for `request`.
    fn resolver(&self, request: &KeyRequest<'_>) -> Result<&dyn KeyResolver, KeyResolutionError> {
        self.policy
            .resolver_for(request)
            .map_err(KeyResolutionError::Refused)
    }
}

#[async_trait::async_trait]
#[deny(clippy::missing_trait_methods)]
impl<P: IssuerKeyPolicy> KeyResolver for PolicyKeyResolver<P> {
    async fn resolve_key(
        &self,
        key: &KeyReference,
        role: KeyRole,
    ) -> Result<Jwk, KeyResolutionError> {
        let request = KeyRequest::new(key, role, unix_now());
        self.resolver(&request)?.resolve_key(key, role).await
    }

    async fn resolve_key_at(
        &self,
        key: &KeyReference,
        role: KeyRole,
        now: i64,
    ) -> Result<Jwk, KeyResolutionError> {
        let request = KeyRequest::new(key, role, now);
        self.resolver(&request)?
            .resolve_key_at(key, role, now)
            .await
    }

    async fn resolve_key_and_path_at(
        &self,
        key: &KeyReference,
        role: KeyRole,
        now: i64,
    ) -> Result<ResolvedKey, KeyResolutionError> {
        let request = KeyRequest::new(key, role, now);
        self.resolver(&request)?
            .resolve_key_and_path_at(key, role, now)
            .await
    }

    async fn resolve_key_for(
        &self,
        request: &KeyRequest<'_>,
    ) -> Result<ResolvedKey, KeyResolutionError> {
        self.resolver(request)?.resolve_key_for(request).await
    }
}

/// The current time in seconds since the Unix epoch, for a request made without one.
fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}

/// An [`IssuerKeyPolicy`] that lists Issuers and the key resolution mechanisms each is held
/// to (ADR 0010).
///
/// | Issuer | Mechanism | Reference resolved |
/// |---|---|---|
/// | HTTPS URL | [`with_key_set`](Self::with_key_set): its JWT VC Issuer Metadata key set | [`KeyReference::Jwks`] |
/// | HTTPS URL | `with_chains` (feature `x509`): an `x5c` chain under the trust anchors permitted for it | [`KeyReference::X509Chain`] |
/// | DID | [`with_did`](Self::with_did): its DID document | [`KeyReference::DidUrl`] |
///
/// Any other reference for a listed Issuer is refused: an Issuer held to its key set is not
/// accepted through a chain for its host name, nor through a key by value. An Issuer it does
/// not list goes to the [fallback](Self::with_fallback), which refuses by default. Holder
/// keys ([`KeyRole::Subject`]) go to the resolver of
/// [`with_subject_keys`](Self::with_subject_keys), refused by default too.
///
/// The Issuer is the `iss` of the token as written. One written as a URL that a URL parser
/// would write otherwise (an upper-case host, a default port, percent-encoding) is refused,
/// not looked up: a key set binds an Issuer compared as a parsed URL, so such a spelling would
/// miss the entry of the Issuer it names and reach the fallback. `https://issuer.example` and
/// `https://issuer.example/` are one Issuer. A DID is compared as written.
///
/// A token without `iss` under a certificate chain, as an SD-JWT VC or a Status List Token may
/// be, is placed by the DNS names of the first certificate of the chain (feature `x509`): the
/// one listed Issuer whose host it names, if that Issuer is held to chains. A certificate that
/// names a listed Issuer not held to chains is refused, as is one that names two listed
/// Issuers, since nothing but the certificate would choose between them. The chain is still
/// validated by the resolver of that Issuer, and the credential's Issuer is still the subject
/// of the certificate, not the entry.
///
/// A request without an Issuer (from a wrapper that does not forward
/// [`KeyResolver::resolve_key_for`], say) holds a key set to the entry of the Issuer URL it
/// carries and a verification method to the entry of its DID, so a listed Issuer is not sent
/// to the fallback for want of its `iss`. A key by value or a `jku`, which name no Issuer,
/// go to the fallback.
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "x509")]
/// # mod example {
/// use identity_kit::resolver::{
///     IssuerPolicy, JwkResolver, KeyResolver, PolicyKeyResolver, X509Resolver,
/// };
/// use url::Url;
///
/// /// `key_sets` resolves key sets (a `JwksResolver`), and `pid_chains` validates chains
/// /// under the trust anchors permitted for `https://pid.example`.
/// fn resolver(
///     key_sets: impl KeyResolver + 'static,
///     pid_chains: X509Resolver,
/// ) -> Result<PolicyKeyResolver<IssuerPolicy>, url::ParseError> {
///     let policy = IssuerPolicy::new()
///         // `https://bank.example` through the key set it publishes, never a chain.
///         .with_key_set(Url::parse("https://bank.example")?, key_sets)
///         // `https://pid.example` through chains under its trust anchors, never a key set.
///         .with_chains(Url::parse("https://pid.example")?, pid_chains)
///         // Holders by the keys they put in their tokens.
///         .with_subject_keys(JwkResolver);
///     Ok(PolicyKeyResolver::new(policy))
/// }
/// # }
/// ```
#[derive(Clone, Default)]
pub struct IssuerPolicy {
    urls: BTreeMap<String, UrlIssuer>,
    dids: BTreeMap<String, Arc<dyn KeyResolver>>,
    fallback: Option<Arc<dyn KeyResolver>>,
    subject_keys: Option<Arc<dyn KeyResolver>>,
}

/// The mechanisms an Issuer named by an HTTPS URL is held to.
#[derive(Clone, Default)]
struct UrlIssuer {
    key_set: Option<Arc<dyn KeyResolver>>,
    chains: Option<Arc<dyn KeyResolver>>,
}

/// The entry of an Issuer in an [`IssuerPolicy`].
enum Entry<'a> {
    Url(&'a UrlIssuer),
    Did(&'a dyn KeyResolver),
}

impl IssuerPolicy {
    /// A policy that lists no Issuer and refuses every reference.
    pub fn new() -> Self {
        Self::default()
    }

    /// This policy, holding `issuer` to its key set (JWT VC Issuer Metadata, SD-JWT VC §3.5)
    /// as `resolver` resolves it, `JwksResolver` (feature `jwks`) say.
    #[must_use]
    pub fn with_key_set(mut self, issuer: Url, resolver: impl KeyResolver + 'static) -> Self {
        self.urls.entry(issuer.into()).or_default().key_set = Some(Arc::new(resolver));
        self
    }

    /// This policy, holding `issuer` to `x5c` certificate chains as `resolver` validates them:
    /// an `X509Resolver` built with the trust anchors permitted for `issuer`, and the
    /// certificates pinned for it. Issuers that share anchors share one resolver behind an
    /// [`Arc`].
    #[cfg(feature = "x509")]
    #[cfg_attr(docsrs, doc(cfg(feature = "x509")))]
    #[must_use]
    pub fn with_chains(mut self, issuer: Url, resolver: impl KeyResolver + 'static) -> Self {
        self.urls.entry(issuer.into()).or_default().chains = Some(Arc::new(resolver));
        self
    }

    /// This policy, holding the DID `issuer` to the verification methods of its DID document
    /// as `resolver` dereferences them, a [`Resolver`](super::Resolver) say.
    #[must_use]
    pub fn with_did(mut self, issuer: &Did, resolver: impl KeyResolver + 'static) -> Self {
        self.dids.insert(issuer.to_string(), Arc::new(resolver));
        self
    }

    /// This policy, resolving the keys of Issuers it does not list, and of tokens that claim
    /// no Issuer and that it cannot place, with `resolver`. Without one, they are refused.
    ///
    /// The fallback is asked for any reference such a token makes, so it is a resolver the
    /// verifier would trust for any Issuer.
    #[must_use]
    pub fn with_fallback(mut self, resolver: impl KeyResolver + 'static) -> Self {
        self.fallback = Some(Arc::new(resolver));
        self
    }

    /// This policy, resolving holder keys ([`KeyRole::Subject`]: a presentation, a key binding
    /// JWT) with `resolver`, whatever the Issuer. Without one, they are refused.
    #[must_use]
    pub fn with_subject_keys(mut self, resolver: impl KeyResolver + 'static) -> Self {
        self.subject_keys = Some(Arc::new(resolver));
        self
    }

    /// The entry of the Issuer `iss`, if the policy lists it.
    fn entry(&self, iss: &str) -> Result<Option<Entry<'_>>, PolicyRefusal> {
        if Did::parse(iss).is_ok() {
            return Ok(self.dids.get(iss).map(|resolver| Entry::Did(&**resolver)));
        }
        let Ok(url) = Url::parse(iss) else {
            return Ok(None);
        };
        let canonical = url.as_str();
        let written_canonically =
            iss == canonical || (url.path() == "/" && canonical.strip_suffix('/') == Some(iss));
        if !written_canonically {
            return Err(PolicyRefusal::new(format!(
                "the Issuer `{iss}`, which is not written as its URL `{canonical}` is"
            )));
        }
        Ok(self.urls.get(canonical).map(Entry::Url))
    }

    /// The fallback, or a refusal of `what`.
    fn fallback(&self, what: impl FnOnce() -> String) -> Result<&dyn KeyResolver, PolicyRefusal> {
        self.fallback
            .as_deref()
            .ok_or_else(|| PolicyRefusal::new(what()))
    }

    /// The resolver for a token that claims no Issuer.
    fn without_issuer(&self, key: &KeyReference) -> Result<&dyn KeyResolver, PolicyRefusal> {
        #[cfg(feature = "x509")]
        if let KeyReference::X509Chain(chain) = key {
            return self.by_certificate(chain);
        }
        self.fallback(|| format!("{key} for a token that claims no Issuer"))
    }

    /// The resolver for `chain` in a token that claims no Issuer: that of the one listed
    /// Issuer whose host its first certificate names.
    #[cfg(feature = "x509")]
    fn by_certificate(&self, chain: &[Vec<u8>]) -> Result<&dyn KeyResolver, PolicyRefusal> {
        let leaf = chain
            .first()
            .and_then(|leaf| super::X509Certificate::from_der(leaf).ok())
            .ok_or_else(|| {
                PolicyRefusal::new("an `x5c` chain whose first certificate does not parse")
            })?;
        let mut named = self.urls.iter().filter(|(issuer, _)| leaf.binds(issuer));
        match (named.next(), named.next()) {
            (None, _) => self.fallback(|| {
                "an `x5c` chain that names no listed Issuer, for a token that claims none"
                    .to_owned()
            }),
            (Some((issuer, entry)), None) => entry.chains.as_deref().ok_or_else(|| {
                PolicyRefusal::new(format!(
                    "an `x5c` chain naming `{issuer}`, which it does not hold to chains"
                ))
            }),
            (Some((first, _)), Some((second, _))) => Err(PolicyRefusal::new(format!(
                "an `x5c` chain that names both `{first}` and `{second}`, for a token that \
                 claims neither"
            ))),
        }
    }
}

impl IssuerKeyPolicy for IssuerPolicy {
    fn resolver_for(&self, request: &KeyRequest<'_>) -> Result<&dyn KeyResolver, PolicyRefusal> {
        let key = request.key;
        match request.role {
            KeyRole::Subject => {
                return self
                    .subject_keys
                    .as_deref()
                    .ok_or_else(|| PolicyRefusal::new(format!("{key} as a holder key")));
            }
            KeyRole::Issuer => {}
        }
        let named;
        let iss = match (request.issuer, key) {
            (Some(iss), _) => iss,
            // Without the Issuer of the token (a request made without one, a wrapper that
            // drops it), a reference that names its Issuer is held to that Issuer's entry:
            // a listed Issuer keeps its rules, and does not reach the fallback.
            (None, KeyReference::Jwks { issuer, .. }) => issuer.as_str(),
            (None, KeyReference::DidUrl(url)) => {
                named = url.did().to_string();
                &named
            }
            (None, _) => return self.without_issuer(key),
        };
        let refused = |mechanism: &str| {
            PolicyRefusal::new(format!("{mechanism} for `{iss}`, which it holds to others"))
        };
        match (self.entry(iss)?, key) {
            (None, _) => self.fallback(|| format!("{key} for `{iss}`, which it does not list")),
            (Some(Entry::Url(entry)), KeyReference::Jwks { .. }) => entry
                .key_set
                .as_deref()
                .ok_or_else(|| refused("its key set")),
            (Some(Entry::Url(entry)), KeyReference::X509Chain(_)) => entry
                .chains
                .as_deref()
                .ok_or_else(|| refused("an `x5c` chain")),
            (Some(Entry::Did(resolver)), KeyReference::DidUrl(_)) => Ok(resolver),
            (Some(_), other) => Err(refused(&other.to_string())),
        }
    }
}

impl fmt::Debug for IssuerPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let urls: Vec<_> = self
            .urls
            .iter()
            .map(|(issuer, entry)| {
                let mut mechanisms = Vec::new();
                if entry.key_set.is_some() {
                    mechanisms.push("key set");
                }
                if entry.chains.is_some() {
                    mechanisms.push("chains");
                }
                (issuer, mechanisms)
            })
            .collect();
        f.debug_struct("IssuerPolicy")
            .field("urls", &urls)
            .field("dids", &self.dids.keys().collect::<Vec<_>>())
            .field("fallback", &self.fallback.is_some())
            .field("subject_keys", &self.subject_keys.is_some())
            .finish()
    }
}
