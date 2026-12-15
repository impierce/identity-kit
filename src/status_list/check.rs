//! [`StatusListCheck`]: the Token Status List as a [`StatusCheck`], over an [`HttpClient`].

use url::Url;

use crate::jose::{AcceptedAlgorithms, DefaultVerifier, JwsVerifier};
use crate::methods::web::{HttpClient, HttpResponse, fetchable};
use crate::resolver::{JwsKeyError, KeyReference, KeyResolver, KeyRole, resolve_jws_key};
use crate::vc::Jwt;
use crate::vc::validation::{CredentialStatus, StatusCheck, StatusError, TimeOptions};

use super::{StatusListError, StatusListToken, StatusMechanism};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// A [`StatusCheck`] for the Token Status List: for the `status` claim of an SD-JWT
/// credential or of a JWT credential ([`CredentialStatus::StatusClaim`]), fetches the status
/// list token from the referenced URI with an [`HttpClient`], verifies it was signed by
/// the key its header names ([`KeyReference::candidates`] with the token's `iss`, the first
/// of them the resolver handles), resolved for [`KeyRole::Issuer`] at the validation time,
/// checks it was issued by the validation time and has not expired,
/// each within the validation's leeway ([`StatusListToken::status_of`]), and reads the status
/// at the referenced index (Token Status List §8).
///
/// When the token has an `iss`, the key must belong to it ([`KeyReference::binds_to`]);
/// without one, only a key named by a DID URL or certified by an `x5c` chain is accepted,
/// since a key by value or a key set could be anybody's. HAIP 1.0 §6.1 requires the chain:
/// with the `x509` feature, give the check an `X509Resolver`. Beyond that the check trusts the
/// key the reference resolves to; whether that key may speak for the list is the
/// application's policy to enforce around it, by restricting the resolver, say. That matters
/// most for a token without `iss` under a chain: any certificate under the resolver's trust
/// anchors signs it, so give the check trust anchors that certify status list issuers only.
///
/// The check accepts a token signed in any algorithm unless it is given a list
/// ([`with_accepted_algorithms`](Self::with_accepted_algorithms)); a token signed in another
/// one fails with [`StatusError::DisallowedAlgorithm`] once its header is decoded: its list is
/// not decompressed, its key not resolved and its signature not verified. The list is the
/// check's own: the status list token is signed by the Status Issuer, whose key and algorithm
/// need not be those of the issuer of the credential, and the `accepted_algorithms` of the
/// options a credential is validated with do not reach it.
///
/// # Fetching
///
/// Every request asks for `application/statuslist+jwt` ([`StatusListToken::MEDIA_TYPE`])
/// through [`HttpClient::get_accepting`]. `ReqwestClient` (feature `reqwest`) also
/// negotiates gzip, which the draft recommends Status Providers use.
///
/// A 301, 302, 303, 307 or 308 response is followed, as the draft recommends: its
/// [`location`](HttpResponse::location) is resolved against the URL
/// that returned it and fetched with a new request through the same client, so that every
/// hop passes the client's checks. The check refuses a target that is not `https` (unless the
/// client [allows plain `http`](HttpClient::allows_plain_http) for it), a URL
/// already visited (a loop), a redirect without a `Location`, and more than
/// [`MAX_REDIRECTS`](Self::MAX_REDIRECTS) redirects.
///
/// The status list URI comes from the credential, and a redirect target from whoever serves
/// it, so the client fetches whatever an issuer names: `client` must enforce the protections
/// `ReqwestClient` does (HTTPS only, no redirects of its own, no non-public addresses after
/// name resolution, a body limit and a timeout), or the status check becomes a request
/// forgery primitive.
pub struct StatusListCheck<C, R, V = DefaultVerifier> {
    client: C,
    resolver: R,
    verifier: V,
    accepted_algorithms: AcceptedAlgorithms,
}

impl<C, R, V> StatusListCheck<C, R, V> {
    /// The most redirects one status list fetch follows.
    pub const MAX_REDIRECTS: usize = 3;
}

impl<C: HttpClient, R: KeyResolver, V: JwsVerifier> StatusListCheck<C, R, V> {
    /// A check fetching with `client`, resolving the status issuer's key with `resolver`
    /// and verifying with `verifier`.
    pub fn new(client: C, resolver: R, verifier: V) -> Self {
        Self {
            client,
            resolver,
            verifier,
            accepted_algorithms: AcceptedAlgorithms::any(),
        }
    }

    /// This check accepting a status list token signed in one of `algorithms` only: an
    /// array, a slice or a `Vec` of them, none at all when it is empty, or an
    /// [`AcceptedAlgorithms`] ([`AcceptedAlgorithms::any`] lifts the restriction). The list
    /// replaces the one set before; it is not added to it. It governs the status list token
    /// alone, not the credential whose status is asked for.
    #[must_use]
    pub fn with_accepted_algorithms(mut self, algorithms: impl Into<AcceptedAlgorithms>) -> Self {
        self.accepted_algorithms = algorithms.into();
        self
    }

    /// The algorithms a status list token may be signed in; every algorithm unless
    /// [`with_accepted_algorithms`](Self::with_accepted_algorithms) set a list.
    pub const fn accepted_algorithms(&self) -> &AcceptedAlgorithms {
        &self.accepted_algorithms
    }

    /// The response for `uri`, following redirects as the type documentation describes.
    async fn get(&self, uri: &str) -> Result<HttpResponse, StatusError> {
        let unavailable = |reason: String, source: Option<BoxError>| StatusError::Unavailable {
            uri: uri.to_owned(),
            reason,
            source,
        };
        let mut url = Url::parse(uri).map_err(|e| StatusError::InvalidList {
            uri: uri.to_owned(),
            reason: "the URI is not a URL".to_owned(),
            source: Some(Box::new(e)),
        })?;
        let mut visited = vec![url.clone()];
        loop {
            let response = self
                .client
                .get_accepting(&url, StatusListToken::MEDIA_TYPE)
                .await
                .map_err(|e| unavailable(format!("fetching {url}"), Some(Box::new(e))))?;
            if !matches!(response.status, 301 | 302 | 303 | 307 | 308) {
                return Ok(response);
            }
            if visited.len() > Self::MAX_REDIRECTS {
                return Err(unavailable(
                    format!("more than {} redirects", Self::MAX_REDIRECTS),
                    None,
                ));
            }
            let location = response.location.ok_or_else(|| {
                unavailable(
                    format!(
                        "{url} answered HTTP {} without a `Location`",
                        response.status
                    ),
                    None,
                )
            })?;
            let next = url.join(&location).map_err(|e| {
                unavailable(
                    format!("redirect from {url} to {location:?}"),
                    Some(Box::new(e)),
                )
            })?;
            if !fetchable(&self.client, &next) {
                return Err(unavailable(
                    format!("redirect from {url} to {next}, which is not HTTPS"),
                    None,
                ));
            }
            if visited.contains(&next) {
                return Err(unavailable(format!("redirect loop at {next}"), None));
            }
            visited.push(next.clone());
            url = next;
        }
    }

    /// The status list token at `uri`, fetched and verified at `time`.
    async fn fetch(&self, uri: &str, time: TimeOptions) -> Result<StatusListToken, StatusError> {
        let invalid = |reason: &str, source: Option<BoxError>| StatusError::InvalidList {
            uri: uri.to_owned(),
            reason: reason.to_owned(),
            source,
        };
        let response = self.get(uri).await?;
        if !(200..300).contains(&response.status) {
            return Err(StatusError::Unavailable {
                uri: uri.to_owned(),
                reason: format!("HTTP {}", response.status),
                source: None,
            });
        }
        let body = String::from_utf8(response.body)
            .map_err(|e| invalid("the body is not UTF-8", Some(Box::new(e))))?;
        let not_a_token = |e: BoxError| invalid("not a status list token", Some(e));
        let jwt = Jwt::new(body.trim()).map_err(|e| not_a_token(Box::new(e)))?;
        let jws = jwt.decode().map_err(|e| not_a_token(Box::new(e)))?;
        // On the header alone: the payload, with the compressed list in it, is decoded after.
        if !self.accepted_algorithms.accepts(jws.alg()) {
            return Err(StatusError::DisallowedAlgorithm {
                uri: uri.to_owned(),
                algorithm: jws.alg(),
            });
        }
        let (_, token) = StatusListToken::decode(&jwt).map_err(|e| not_a_token(Box::new(e)))?;
        let iss = token.additional.get("iss").and_then(|iss| iss.as_str());
        let (reference, key) = resolve_jws_key(
            &self.resolver,
            &jws,
            iss,
            KeyRole::Issuer,
            time.now().unix_seconds(),
        )
        .await
        .map_err(|error| match error {
            JwsKeyError::Reference(e) => invalid("no key to verify it with", Some(Box::new(e))),
            JwsKeyError::Resolution { key, source } => StatusError::UnresolvedKey {
                uri: uri.to_owned(),
                key: key.to_string(),
                source,
            },
        })?;
        jws.verify(&self.verifier, &key)
            .map_err(|e| invalid("the signature does not verify", Some(Box::new(e))))?;
        // Without an `iss`, a key by value or a key set could be anybody's; a DID URL names its
        // DID, and a certificate chain its subject.
        let bound = match iss {
            Some(iss) => reference.binds_to(Some(iss), &key),
            None => match reference {
                KeyReference::DidUrl(_) => true,
                KeyReference::X509Chain(_) => reference.binds_to(None, &key),
                _ => false,
            },
        };
        if !bound {
            return Err(invalid(
                &format!("key {reference} does not belong to the issuer {iss:?}"),
                None,
            ));
        }
        Ok(token)
    }
}

#[async_trait::async_trait]
impl<C: HttpClient, R: KeyResolver, V: JwsVerifier> StatusCheck for StatusListCheck<C, R, V> {
    /// Checks the Token Status List reference of a `status` claim; a `credentialStatus`
    /// entry, or a `status` claim without one, is [`StatusError::Unsupported`].
    async fn check(
        &self,
        status: CredentialStatus<'_>,
        time: TimeOptions,
    ) -> Result<(), StatusError> {
        // One validation time for the token's key and for the token.
        let time = time.pinned();
        let CredentialStatus::StatusClaim(status) = status else {
            return Err(StatusError::Unsupported(status.mechanism()));
        };
        let Some(reference) = &status.status_list else {
            let names: Vec<&str> = status
                .mechanisms()
                .filter_map(|m| match m {
                    StatusMechanism::Other { name, .. } => Some(name),
                    _ => None,
                })
                .collect();
            return Err(StatusError::Unsupported(names.join(", ")));
        };
        let uri = &reference.uri;
        let token = self.fetch(uri, time).await?;
        let status_type = token.status_of(reference, time).map_err(|e| match e {
            StatusListError::Expired { expired_at, now } => StatusError::Expired {
                uri: uri.clone(),
                expired_at,
                now,
            },
            StatusListError::IndexOutOfRange { idx, len } => StatusError::IndexOutOfRange {
                uri: uri.clone(),
                idx,
                len,
            },
            not_yet_issued @ StatusListError::NotYetIssued { .. } => StatusError::InvalidList {
                uri: uri.clone(),
                reason: "it was issued after the validation time".to_owned(),
                source: Some(Box::new(not_yet_issued)),
            },
            other => StatusError::InvalidList {
                uri: uri.clone(),
                reason: "it does not cover the reference".to_owned(),
                source: Some(Box::new(other)),
            },
        })?;
        if status_type.is_valid() {
            Ok(())
        } else {
            Err(StatusError::Invalid(status_type.to_string()))
        }
    }
}

impl<C: core::fmt::Debug, R: core::fmt::Debug, V: core::fmt::Debug> core::fmt::Debug
    for StatusListCheck<C, R, V>
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StatusListCheck")
            .field("client", &self.client)
            .field("resolver", &self.resolver)
            .field("verifier", &self.verifier)
            .field("accepted_algorithms", &self.accepted_algorithms)
            .finish()
    }
}
