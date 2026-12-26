//! Validation of credential and presentation JWTs: signature, binding to the issuer or holder,
//! validity period, audience, nonce and status.
//!
//! The validators take two extension points: a [`KeyResolver`] (from
//! [`resolver`](crate::resolver), re-exported here), which turns the [`KeyReference`] of a JWT
//! into the public key of its signer, and a [`JwsVerifier`](crate::jose::JwsVerifier), which
//! checks the signature and is [`DefaultVerifier`](crate::jose::DefaultVerifier) unless an
//! application substitutes its own. The crate's [`Resolver`](crate::resolver::Resolver)
//! resolves DID URLs; a [`CompositeKeyResolver`](crate::resolver::CompositeKeyResolver) adds
//! keys by value ([`JwkResolver`](crate::resolver::JwkResolver)) or the key sets of HTTPS
//! issuers (`JwksResolver`, feature `jwks`). A [`StatusCheck`] is a third, optional extension
//! point, for `credentialStatus` and the `status` claim, shared with the SD-JWT validators.
//!
//! # What is checked
//!
//! For a credential ([`JwtCredentialValidator`]):
//!
//! 1. The token is a compact JWS signed in an accepted algorithm
//!    ([`CredentialValidationOptions::accepted_algorithms`]: every algorithm unless the options
//!    list some), which is decided once the header is decoded: for a token in another
//!    algorithm the `typ` and the claims of the payload are not read, no key is looked up and
//!    nothing is verified ([`ValidationError::DisallowedAlgorithm`]). Its header names its key
//!    ([`KeyReference::candidates`], with the issuer as `iss`, the first of them the resolver
//!    handles): a `kid` that is a DID URL of the form `did:…#fragment`, a `#fragment` relative
//!    to a DID issuer, an `x5c` certificate chain, a `kid` into the key set of an HTTPS issuer,
//!    or a `jwk` or `jku` header. A path or DID parameters such as
//!    `versionId` in a DID URL are refused, so the signer cannot pick the document version its
//!    key is looked up in (ADR 0004). When `typ` is present it names the profile: `JWT` for
//!    VCDM 1.1, `vc+jwt` for VCDM 2.0, or one of the values the options add
//!    (`CredentialValidationOptions::additional_typ`).
//! 2. The payload is a claims set that maps to a [`Credential`](crate::vc::Credential) (or a
//!    [`CredentialV2`](crate::vc::CredentialV2)), with its registered claims agreeing with the
//!    credential. A payload with `_sd` or `_sd_alg` as a member name anywhere, or an array
//!    element `{"...": "<digest>"}`, is the issuer-signed JWT of an SD-JWT and is refused
//!    ([`ValidationError::SdJwtPayload`]), typed or not: read as a plain JWT, its digests would
//!    be properties and its concealed claims would look absent. The `typ` check alone does not
//!    catch it, since an untyped token is accepted; `SdJwtCredentialValidator` of `sd_jwt_vc`
//!    validates it.
//! 3. The key the reference names is resolved for [`KeyRole::Issuer`] (`assertionMethod` in a
//!    DID document) and verifies the signature.
//! 4. The key belongs to the issuer ([`KeyReference::binds_to`]): the issuer is the DID of the
//!    DID URL, the `did:jwk` or thumbprint of a key by value, or the HTTPS issuer of the key
//!    set.
//! 5. `nbf`, `exp` and `iat`, and the credential's own validity period, hold at the validation
//!    time, within the leeway.
//! 6. `credentialStatus` passes the [`StatusCheck`], per the [`StatusPolicy`], and so does a
//!    `status` claim, which the Token Status List defines for any JWT (§6.1), as
//!    `CredentialStatus::StatusClaim` after the `credentialStatus` entries. With the
//!    `status-list` feature (which `sd-jwt` implies) a `status` claim that does not parse, or
//!    names no status mechanism, is refused; without it the claim cannot be checked, so it
//!    fails under [`StatusPolicy::Strict`] and is ignored otherwise.
//!
//! For a presentation ([`JwtPresentationValidator`]): the same for the presentation JWT, with
//! its own list of accepted algorithms
//! ([`PresentationValidationOptions::accepted_algorithms`], which does not govern the
//! credentials inside), the key resolved for [`KeyRole::Subject`] (`authentication`) and bound to the holder, plus the expected
//! audience and nonce; then every credential it carries is validated as above, and its subject
//! is checked against the holder per the [`SubjectHolderRelationship`]. A VCDM 1.1
//! presentation (`typ` `JWT`, [`validate`](JwtPresentationValidator::validate)) carries
//! credential JWTs in its `vp` claim; a VCDM 2.0 one (`typ` `vp+jwt`,
//! [`validate_v2`](JwtPresentationValidator::validate_v2)) is the payload itself and envelopes
//! `vc+jwt` credentials and, with the `sd-jwt` feature, `vc+sd-jwt` ones (validated as
//! `SdJwtCredentialValidator::validate_v2` of `sd_jwt_vc` does, with the key binding the
//! presentation options require); an envelope of another media type fails for that
//! credential alone.
//!
//! Everything a verifier decides by policy (which issuers to trust, which credential types to
//! accept, what the claims must say) is left to the application, which gets the decoded
//! credential back. [`decode_credential`], [`decode_credential_v2`], [`decode_presentation`]
//! and [`decode_presentation_v2`] decode without verifying, for a look at a token before
//! deciding how to validate it, and refuse an SD-JWT payload as the validators do; [`extract_issuer`] and [`extract_holder`] read just the signer's DID.

use core::time::Duration;
use std::collections::BTreeSet;
use std::sync::Arc;

use crate::did::Did;
use crate::jose::{AcceptedAlgorithms, JwsAlgorithm};
pub use crate::resolver::{
    KeyReference, KeyReferenceError, KeyResolutionError, KeyResolver, KeyRole,
};
use crate::vc::{Jwt, JwtClaims, Timestamp, TypedObject, claims};

pub(crate) mod credential;
mod error;
pub(crate) mod presentation;

#[expect(
    deprecated,
    reason = "re-exported for the VCDM 1.1 JWT profile, deprecated"
)]
pub use credential::decode_credential;
#[cfg(feature = "domain-linkage")]
pub(crate) use credential::decode_credential_vcdm11;
pub use credential::{DecodedCredentialV2, JwtCredentialValidator, decode_credential_v2};
pub use error::{PresentationValidationError, StatusError, ValidationError};
#[expect(
    deprecated,
    reason = "re-exported for the VCDM 1.1 JWT profile, deprecated"
)]
pub use presentation::decode_presentation;
pub use presentation::{
    DecodedPresentationV2, JwtPresentationValidator, PresentedCredentialV2, decode_presentation_v2,
};

/// A validated or decoded VCDM 1.1 credential JWT.
///
/// Deprecated with the VCDM 1.1 JWT profile; domain linkage keeps it as
/// `domain_linkage::DecodedCredential`, which is the same type without the deprecation.
#[deprecated(
    since = "0.6.0",
    note = "the VCDM 1.1 JWT profile is deprecated: use `DecodedCredentialV2` or `sd_jwt_vc`; domain linkage keeps it as `domain_linkage::DecodedCredential`"
)]
pub type DecodedCredential = credential::DecodedCredential;

/// A validated or decoded VCDM 1.1 presentation JWT.
///
/// Deprecated with the VCDM 1.1 JWT profile.
#[deprecated(
    since = "0.6.0",
    note = "the VCDM 1.1 JWT profile is deprecated: use `DecodedPresentationV2`"
)]
pub type DecodedPresentation = presentation::DecodedPresentation;
#[cfg(feature = "linked-vp")]
pub(crate) use presentation::{decode_presentation_entries, decode_presentation_entries_v2};

/// A status entry of a credential, of either credential format, for a [`StatusCheck`].
///
/// # Examples
///
/// ```
/// use identity_kit::vc::TypedObject;
/// use identity_kit::vc::validation::CredentialStatus;
///
/// let entry: TypedObject = serde_json::from_value(serde_json::json!({
///     "id": "https://example.com/credentials/status/3#94567",
///     "type": "BitstringStatusListEntry",
/// }))?;
/// assert_eq!(CredentialStatus::Vcdm(&entry).mechanism(), "BitstringStatusListEntry");
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub enum CredentialStatus<'a> {
    /// A `credentialStatus` entry of a VCDM credential.
    Vcdm(&'a TypedObject),
    /// The `status` claim of a JWT credential of either profile, of an SD-JWT VC or of a VCDM
    /// 2.0 credential secured with SD-JWT (IETF Token Status List §6.1 and other mechanisms).
    #[cfg(feature = "status-list")]
    #[cfg_attr(docsrs, doc(cfg(feature = "status-list")))]
    StatusClaim(&'a crate::status_list::Status),
}

impl CredentialStatus<'_> {
    /// What a check reports as [`StatusError::Unsupported`] for this entry: the `type` of a
    /// `credentialStatus` entry, or the names of the mechanisms in a `status` claim
    /// (`status_list`, and the members of other mechanisms), comma separated.
    pub fn mechanism(&self) -> String {
        match self {
            Self::Vcdm(entry) => entry.object_type().to_owned(),
            #[cfg(feature = "status-list")]
            Self::StatusClaim(status) => status
                .mechanisms()
                .map(|mechanism| match mechanism {
                    crate::status_list::StatusMechanism::StatusList(_) => "status_list",
                    crate::status_list::StatusMechanism::Other { name, .. } => name,
                })
                .collect::<Vec<_>>()
                .join(", "),
        }
    }
}

/// Checks the status of a credential: fetches the status list, bitmap or registry an entry
/// points to and reports whether the credential is still good.
///
/// One check serves both credential formats: the validators hand it every `credentialStatus`
/// entry of a VCDM credential as [`CredentialStatus::Vcdm`] and the `status` claim of a JWT
/// or SD-JWT credential as `CredentialStatus::StatusClaim` (feature `status-list`), so an
/// application implements status checking once. A check that does not understand an entry
/// reports [`StatusError::Unsupported`], which the [`StatusPolicy`] decides about.
/// `StatusListCheck` of `status_list` (features `status-list` and `did-web`) checks the Token
/// Status List and reports every VCDM entry as unsupported.
///
/// # Examples
///
/// A check that knows only the Token Status List, and only the list it was given:
///
/// ```
/// use identity_kit::vc::validation::{CredentialStatus, StatusCheck, StatusError, TimeOptions};
///
/// struct Revoked;
///
/// #[async_trait::async_trait]
/// impl StatusCheck for Revoked {
///     async fn check(&self, status: CredentialStatus<'_>, _: TimeOptions) -> Result<(), StatusError> {
///         match status {
///             #[cfg(feature = "status-list")]
///             CredentialStatus::StatusClaim(status) if status.status_list.is_some() => {
///                 Err(StatusError::Invalid("revoked".to_owned()))
///             }
///             other => Err(StatusError::Unsupported(other.mechanism())),
///         }
///     }
/// }
/// ```
#[async_trait::async_trait]
pub trait StatusCheck: Send + Sync {
    /// Checks `status` at the validation time `time`, against which, with its leeway, a check
    /// judges what it fetched (when a status list token was issued and expires, for
    /// instance). The validators pin `time` to a fixed `now`.
    ///
    /// # Errors
    ///
    /// A [`StatusError`]: [`Unsupported`](StatusError::Unsupported) for an entry or mechanism
    /// the check does not know, [`Unavailable`](StatusError::Unavailable) and the other
    /// variants when the status could not be obtained or trusted,
    /// [`Invalid`](StatusError::Invalid) when the credential is revoked
    /// or suspended.
    async fn check(
        &self,
        status: CredentialStatus<'_>,
        time: TimeOptions,
    ) -> Result<(), StatusError>;
}

// Implements `StatusCheck` for `&T`, `Box<T>` and `Arc<T>` by forwarding every method to `T`.
// A method added to the trait is added here too: one with a default body would still compile
// if left out, and calls through these wrappers would then run the default, not `T`'s
// override. `clippy::missing_trait_methods` turns that omission into an error.
macro_rules! forward_status_check {
    ($($ty:ty),* $(,)?) => {
        $(
            #[async_trait::async_trait]
            #[deny(clippy::missing_trait_methods)]
            impl<T: StatusCheck + ?Sized> StatusCheck for $ty {
                async fn check(
                    &self,
                    status: CredentialStatus<'_>,
                    time: TimeOptions,
                ) -> Result<(), StatusError> {
                    (**self).check(status, time).await
                }
            }
        )*
    };
}

forward_status_check!(&T, Box<T>, Arc<T>);

/// Checks every entry of `statuses` with `check` per `policy`, at `time`, pinned to one `now`
/// for all of them.
pub(crate) async fn check_statuses(
    check: Option<&dyn StatusCheck>,
    statuses: Vec<CredentialStatus<'_>>,
    policy: StatusPolicy,
    time: TimeOptions,
) -> Result<(), ValidationError> {
    if policy == StatusPolicy::SkipAll {
        return Ok(());
    }
    let time = TimeOptions::at(time.now()).with_leeway(time.leeway);
    for status in statuses {
        let result = match check {
            Some(check) => check.check(status, time).await,
            None => Err(StatusError::Unsupported(status.mechanism())),
        };
        match result {
            Ok(()) => {}
            Err(StatusError::Unsupported(_)) if policy == StatusPolicy::SkipUnsupported => {}
            Err(StatusError::Unsupported(mechanism)) => {
                return Err(ValidationError::StatusUnchecked(mechanism));
            }
            Err(error) => return Err(ValidationError::Status(error)),
        }
    }
    Ok(())
}

/// The `status` claim of a JWT credential, which the Token Status List defines for any JWT
/// (§6.1): a `status_list::Status` with the `status-list` feature, uninhabited without it.
#[cfg(feature = "status-list")]
pub(super) type StatusClaim = crate::status_list::Status;

/// The `status` claim of a JWT credential, which the Token Status List defines for any JWT
/// (§6.1): a `status_list::Status` with the `status-list` feature, uninhabited without it.
#[cfg(not(feature = "status-list"))]
pub(super) enum StatusClaim {}

/// The `status` claim of `claims`, for the [`StatusCheck`] beside the `credentialStatus`
/// entries.
///
/// With the `status-list` feature the claim is parsed, and one that does not parse, or names no
/// status mechanism, is an [`InvalidClaim`](crate::vc::CredentialError::InvalidClaim)
/// whatever the `policy`. Without it the claim cannot be handed to a check, so it fails under
/// [`StatusPolicy::Strict`] as an unchecked entry and is ignored otherwise.
pub(super) fn status_claim(
    claims: &JwtClaims,
    policy: StatusPolicy,
) -> Result<Option<StatusClaim>, ValidationError> {
    let Some(status) = claims.additional.get("status") else {
        return Ok(None);
    };
    #[cfg(feature = "status-list")]
    {
        let _ = policy;
        let invalid = |reason: String| crate::vc::CredentialError::InvalidClaim {
            claim: "status",
            reason,
        };
        let status: StatusClaim =
            serde_json::from_value(status.clone()).map_err(|e| invalid(e.to_string()))?;
        // The claim references at least one status mechanism (Token Status List §6.1).
        if status.is_empty() {
            return Err(invalid("names no status mechanism".to_owned()).into());
        }
        Ok(Some(status))
    }
    #[cfg(not(feature = "status-list"))]
    {
        let _ = status;
        match policy {
            StatusPolicy::Strict => Err(ValidationError::StatusUnchecked("status".to_owned())),
            _ => Ok(None),
        }
    }
}

/// `status` as the entry a [`StatusCheck`] is handed.
pub(super) fn status_claim_entry(status: &StatusClaim) -> CredentialStatus<'_> {
    #[cfg(feature = "status-list")]
    {
        CredentialStatus::StatusClaim(status)
    }
    #[cfg(not(feature = "status-list"))]
    {
        match *status {}
    }
}

/// What to do about a status entry: a `credentialStatus` entry, or the `status` claim of an
/// SD-JWT credential or of a JWT credential.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StatusPolicy {
    /// Every entry must pass the validator's [`StatusCheck`]; without one, or for a type it
    /// does not support, validation fails.
    #[default]
    Strict,
    /// Entries of a type the [`StatusCheck`] does not support, or any entry when there is no
    /// check, are ignored.
    SkipUnsupported,
    /// Every status entry is ignored: `credentialStatus` and the `status` claim.
    SkipAll,
}

/// Whether to stop at the first failing credential of a presentation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FailFast {
    /// Stop at the first credential that fails.
    #[default]
    FirstError,
    /// Validate every credential and report all failures.
    AllErrors,
}

/// How the subject of a presented credential must relate to the holder presenting it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SubjectHolderRelationship {
    /// Every subject of every credential must be the holder. A bearer credential fails.
    #[default]
    AlwaysSubject,
    /// As [`AlwaysSubject`](Self::AlwaysSubject), but only for credentials whose
    /// `nonTransferable` property is `true`.
    SubjectOnNonTransferable,
    /// Not checked.
    Any,
}

/// The validation time and the clock skew allowed around it.
///
/// # Examples
///
/// ```
/// use std::time::Duration;
///
/// use identity_kit::vc::Timestamp;
/// use identity_kit::vc::validation::TimeOptions;
///
/// let fixed = TimeOptions::at("2019-11-06T00:00:00Z".parse::<Timestamp>()?)
///     .with_leeway(Duration::from_secs(60));
/// assert_eq!(fixed.now().to_string(), "2019-11-06T00:00:00Z");
/// assert_eq!(fixed.leeway, Duration::from_secs(60));
/// assert!(TimeOptions::default().now() > fixed.now());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct TimeOptions {
    /// The validation time; the current time when `None`.
    pub now: Option<Timestamp>,
    /// How far `nbf`, `exp` and `iat` may miss the validation time and still pass; zero by
    /// default.
    pub leeway: Duration,
}

impl TimeOptions {
    /// Options validating at `now`.
    pub fn at(now: Timestamp) -> Self {
        Self {
            now: Some(now),
            leeway: Duration::ZERO,
        }
    }

    /// These options with `leeway`.
    #[must_use]
    pub fn with_leeway(mut self, leeway: Duration) -> Self {
        self.leeway = leeway;
        self
    }

    /// The validation time.
    ///
    /// # Panics
    ///
    /// Without a fixed time, when the system clock is set after year 9999, as
    /// [`Timestamp::now`].
    pub fn now(&self) -> Timestamp {
        self.now.unwrap_or_else(Timestamp::now)
    }

    /// These options at the validation time they name now: a validation reads the clock
    /// once, so that a key and the claims it signed are checked at the same instant.
    pub(crate) fn pinned(self) -> Self {
        Self {
            now: Some(self.now()),
            ..self
        }
    }

    /// The validation time, and the earliest and latest times the leeway lets pass for it.
    ///
    /// The earliest is `None` when the leeway reaches before the range of `Timestamp`, so that
    /// no expiry counts as passed; the latest saturates, as no time is after
    /// [`Timestamp::MAX`].
    pub(crate) fn window(&self) -> (Timestamp, Option<Timestamp>, Timestamp) {
        let now = self.now();
        let earliest = now.checked_sub(self.leeway);
        let latest = now.saturating_add(self.leeway);
        (now, earliest, latest)
    }

    /// Checks that `now` is within `[not_before, expires)` with the leeway, and that
    /// `issued_at` is not in the future.
    ///
    /// # Errors
    ///
    /// [`ValidationError::NotYetValid`], [`ValidationError::Expired`] or
    /// [`ValidationError::IssuedInFuture`].
    pub fn check(
        &self,
        not_before: Option<Timestamp>,
        expires: Option<Timestamp>,
        issued_at: Option<Timestamp>,
    ) -> Result<(), ValidationError> {
        let (now, earliest, latest) = self.window();
        if let Some(not_before) = not_before
            && not_before > latest
        {
            return Err(ValidationError::NotYetValid { not_before, now });
        }
        if let Some(expired_at) = expires
            && earliest.is_some_and(|earliest| expired_at <= earliest)
        {
            return Err(ValidationError::Expired { expired_at, now });
        }
        if let Some(issued_at) = issued_at
            && issued_at > latest
        {
            return Err(ValidationError::IssuedInFuture { issued_at, now });
        }
        Ok(())
    }

    /// Checks the registered time claims of `claims`: `nbf`, `exp` and `iat`.
    ///
    /// A claim past the range of [`Timestamp`] counts as [`Timestamp::MAX`] when positive and
    /// [`Timestamp::MIN`] when negative: an `exp` after year 9999 has not passed, an `nbf` or
    /// `iat` after it is in the future, as the Token Status List check reads them too.
    ///
    /// # Errors
    ///
    /// As [`check`](Self::check).
    pub fn check_claims(&self, claims: &JwtClaims) -> Result<(), ValidationError> {
        self.check(
            claims.nbf.map(saturated),
            claims.exp.map(saturated),
            claims.iat.map(saturated),
        )
    }
}

/// The time a `NumericDate` names, or the end of the range of [`Timestamp`] its sign points
/// to when it is past it.
pub(crate) fn saturated(numeric_date: i64) -> Timestamp {
    JwtClaims::timestamp(numeric_date).unwrap_or(if numeric_date.is_negative() {
        Timestamp::MIN
    } else {
        Timestamp::MAX
    })
}

/// Options of [`JwtCredentialValidator`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CredentialValidationOptions {
    /// The validation time and leeway.
    pub time: TimeOptions,
    /// What to do about `credentialStatus`.
    pub status: StatusPolicy,
    /// Header `typ` values accepted besides the profile's own (`JWT` for VCDM 1.1, `vc+jwt`
    /// for VCDM 2.0); none by default. A token without `typ` is always accepted.
    pub additional_typ: BTreeSet<String>,
    /// The algorithms the credential JWT may be signed in, by its issuer; every algorithm by
    /// default. A credential signed in another one fails with
    /// [`ValidationError::DisallowedAlgorithm`]: its claims are not read, its key not resolved
    /// and its signature not verified.
    ///
    /// The list governs the signature of the credential and no other. The token a status
    /// check fetches is signed by its own party and held to the list of that check (for a
    /// Token Status List, `StatusListCheck::with_accepted_algorithms`); a presentation and a
    /// key binding JWT have the lists of their own options.
    pub accepted_algorithms: AcceptedAlgorithms,
}

impl CredentialValidationOptions {
    /// Default options: validate now without leeway, [`StatusPolicy::Strict`].
    pub fn new() -> Self {
        Self::default()
    }

    /// These options with `time`.
    #[must_use]
    pub fn with_time(mut self, time: TimeOptions) -> Self {
        self.time = time;
        self
    }

    /// These options with `status`.
    #[must_use]
    pub fn with_status(mut self, status: StatusPolicy) -> Self {
        self.status = status;
        self
    }

    /// These options also accepting a credential whose header `typ` is `typ`.
    #[must_use]
    pub fn with_additional_typ(mut self, typ: impl Into<String>) -> Self {
        self.additional_typ.insert(typ.into());
        self
    }

    /// These options accepting a credential JWT signed in one of `algorithms` only: an
    /// array, a slice or a `Vec` of them, none at all when it is empty, or an
    /// [`AcceptedAlgorithms`] ([`AcceptedAlgorithms::any`] lifts the restriction). The list
    /// replaces the one set before; it is not added to it. It governs the signature of the
    /// credential alone; see [`accepted_algorithms`](Self::accepted_algorithms).
    #[must_use]
    pub fn with_accepted_algorithms(mut self, algorithms: impl Into<AcceptedAlgorithms>) -> Self {
        self.accepted_algorithms = algorithms.into();
        self
    }
}

/// Options of [`JwtPresentationValidator`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PresentationValidationOptions {
    /// The validation time and leeway of the presentation JWT.
    pub time: TimeOptions,
    /// The audience the presentation must name in `aud`, if any is required.
    pub audience: Option<String>,
    /// The `nonce` the presentation must carry, if one is required.
    pub nonce: Option<String>,
    /// How credential subjects must relate to the holder.
    pub subject_holder: SubjectHolderRelationship,
    /// The options every presented credential is validated with.
    pub credentials: CredentialValidationOptions,
    /// Whether to stop at the first failing credential.
    pub fail_fast: FailFast,
    /// Header `typ` values accepted for the presentation JWT besides the profile's own (`JWT`
    /// for VCDM 1.1, `vp+jwt` for VCDM 2.0), by both profiles; none by default. A token
    /// without `typ` is always accepted. The credentials' own are
    /// [`CredentialValidationOptions::additional_typ`].
    pub additional_typ: BTreeSet<String>,
    /// The algorithms the presentation JWT may be signed in, by its holder; every algorithm by
    /// default. A presentation signed in another one fails with
    /// [`ValidationError::DisallowedAlgorithm`]: its claims are not read, the holder's key not
    /// resolved and the signature not verified.
    ///
    /// The list governs the signature of the presentation alone. The credentials inside are
    /// signed by their issuers and held to
    /// [`CredentialValidationOptions::accepted_algorithms`] of
    /// [`credentials`](Self::credentials); the key binding JWT of an enveloped credential
    /// secured with SD-JWT is signed by the holder's key of that credential and held to the
    /// list of the `key_binding` options (`KeyBindingOptions::accepted_algorithms`, with the
    /// `sd-jwt` feature); a status list token is held to the list of its status check. A list
    /// set here and nowhere else leaves all of them unrestricted.
    ///
    /// A verifier that announces one list for all of them hands it to
    /// [`with_accepted_algorithms_for_presentation_and_credentials`](Self::with_accepted_algorithms_for_presentation_and_credentials):
    /// the `alg_values` of the `jwt_vc_json` format of OpenID4VP (Appendix B.1.3.1) is one
    /// list, which the `alg` of the presented credential or presentation must match. The lists
    /// are apart here because the parties are, and because OpenID4VP announces them apart for
    /// SD-JWT, as `sd-jwt_alg_values` and `kb-jwt_alg_values`.
    pub accepted_algorithms: AcceptedAlgorithms,
    /// The key binding every enveloped credential secured with SD-JWT must prove, if any
    /// is required; none by default, since the presentation JWT already proves holder
    /// control. See [`JwtPresentationValidator::validate_v2`].
    #[cfg(feature = "sd-jwt")]
    #[cfg_attr(docsrs, doc(cfg(feature = "sd-jwt")))]
    pub key_binding: Option<crate::sd_jwt_vc::KeyBindingOptions>,
    /// When the key binding of an enveloped credential secured with SD-JWT is required:
    /// [`KeyBindingPolicy::WhenRequested`](crate::sd_jwt_vc::KeyBindingPolicy::WhenRequested),
    /// whenever [`key_binding`](Self::key_binding) is set, by default.
    #[cfg(feature = "sd-jwt")]
    #[cfg_attr(docsrs, doc(cfg(feature = "sd-jwt")))]
    pub key_binding_policy: crate::sd_jwt_vc::KeyBindingPolicy,
}

impl PresentationValidationOptions {
    /// Default options: validate now without leeway, no audience or nonce required,
    /// [`SubjectHolderRelationship::AlwaysSubject`], default credential options,
    /// [`FailFast::FirstError`].
    pub fn new() -> Self {
        Self::default()
    }

    /// These options with `time`, for the presentation JWT only.
    #[must_use]
    pub fn with_time(mut self, time: TimeOptions) -> Self {
        self.time = time;
        self
    }

    /// These options requiring `audience`.
    #[must_use]
    pub fn with_audience(mut self, audience: impl Into<String>) -> Self {
        self.audience = Some(audience.into());
        self
    }

    /// These options requiring `nonce`.
    #[must_use]
    pub fn with_nonce(mut self, nonce: impl Into<String>) -> Self {
        self.nonce = Some(nonce.into());
        self
    }

    /// These options with `relationship`.
    #[must_use]
    pub fn with_subject_holder(mut self, relationship: SubjectHolderRelationship) -> Self {
        self.subject_holder = relationship;
        self
    }

    /// These options validating credentials with `credentials`.
    #[must_use]
    pub fn with_credentials(mut self, credentials: CredentialValidationOptions) -> Self {
        self.credentials = credentials;
        self
    }

    /// These options with `fail_fast`.
    #[must_use]
    pub fn with_fail_fast(mut self, fail_fast: FailFast) -> Self {
        self.fail_fast = fail_fast;
        self
    }

    /// These options also accepting a presentation whose header `typ` is `typ`.
    #[must_use]
    pub fn with_additional_typ(mut self, typ: impl Into<String>) -> Self {
        self.additional_typ.insert(typ.into());
        self
    }

    /// These options accepting a presentation JWT signed in one of `algorithms` only: an
    /// array, a slice or a `Vec` of them, none at all when it is empty, or an
    /// [`AcceptedAlgorithms`] ([`AcceptedAlgorithms::any`] lifts the restriction). The list
    /// replaces the one set before; it is not added to it.
    ///
    /// It governs the signature of the presentation alone: the credentials it carries and
    /// their key binding JWTs are not held to it. See
    /// [`accepted_algorithms`](Self::accepted_algorithms) for the options that govern those,
    /// and
    /// [`with_accepted_algorithms_for_presentation_and_credentials`](Self::with_accepted_algorithms_for_presentation_and_credentials)
    /// for one list for all of them.
    #[must_use]
    pub fn with_accepted_algorithms(mut self, algorithms: impl Into<AcceptedAlgorithms>) -> Self {
        self.accepted_algorithms = algorithms.into();
        self
    }

    /// These options with one list of accepted `algorithms` for the presentation JWT, for
    /// every credential it carries and, with the `sd-jwt` feature, for the key binding JWT of
    /// a credential secured with SD-JWT: it sets
    /// [`accepted_algorithms`](Self::accepted_algorithms), the list of
    /// [`credentials`](Self::credentials) and the list of the `key_binding` options, when
    /// there are any. Each list is replaced, not added to.
    ///
    /// Call it after `with_credentials` and `with_key_binding`: those replace the options this
    /// has set a list on, with whatever list theirs carry. The token a status check fetches is
    /// not covered; its list is the check's own.
    #[must_use]
    pub fn with_accepted_algorithms_for_presentation_and_credentials(
        mut self,
        algorithms: impl Into<AcceptedAlgorithms>,
    ) -> Self {
        let algorithms = algorithms.into();
        self.credentials.accepted_algorithms = algorithms.clone();
        #[cfg(feature = "sd-jwt")]
        if let Some(key_binding) = &mut self.key_binding {
            key_binding.accepted_algorithms = algorithms.clone();
        }
        self.accepted_algorithms = algorithms;
        self
    }

    /// These options requiring `key_binding` of every enveloped credential secured with
    /// SD-JWT.
    #[cfg(feature = "sd-jwt")]
    #[cfg_attr(docsrs, doc(cfg(feature = "sd-jwt")))]
    #[must_use]
    pub fn with_key_binding(mut self, key_binding: crate::sd_jwt_vc::KeyBindingOptions) -> Self {
        self.key_binding = Some(key_binding);
        self
    }

    /// These options with `policy` deciding when the key binding of an enveloped credential
    /// secured with SD-JWT is required.
    #[cfg(feature = "sd-jwt")]
    #[cfg_attr(docsrs, doc(cfg(feature = "sd-jwt")))]
    #[must_use]
    pub fn with_key_binding_policy(mut self, policy: crate::sd_jwt_vc::KeyBindingPolicy) -> Self {
        self.key_binding_policy = policy;
        self
    }
}

/// Refuses a signature in `alg` unless `accepted` lists it, or lists nothing in particular.
/// The validators call it once the header is decoded, before they read the payload or resolve
/// a key for the signature.
pub(crate) fn check_algorithm(
    alg: JwsAlgorithm,
    accepted: &AcceptedAlgorithms,
) -> Result<(), ValidationError> {
    if accepted.accepts(alg) {
        Ok(())
    } else {
        Err(ValidationError::DisallowedAlgorithm(alg))
    }
}

/// The DID of the issuer of a credential JWT, read without verifying anything: `iss`, else
/// the `issuer` of the `vc` claim (VCDM 1.1) or of the payload (VCDM 2.0).
///
/// # Errors
///
/// [`ValidationError::Jws`] or [`ValidationError::Payload`] when the token does not decode,
/// [`ValidationError::Credential`] when it names no issuer, and [`ValidationError::NotDid`]
/// when the issuer is not a DID.
pub fn extract_issuer(jwt: &Jwt) -> Result<Did, ValidationError> {
    let claims = decode_claims(jwt)?;
    let issuer = claims
        .iss
        .clone()
        .or_else(|| property_id(&claims, "vc", "issuer"))
        .ok_or(crate::vc::CredentialError::MissingClaim("iss"))?;
    Did::parse(&issuer).map_err(|_| ValidationError::NotDid {
        role: "issuer",
        id: issuer,
    })
}

/// The DID of the holder of a presentation JWT, read without verifying anything: `iss`, else
/// the `holder` of the `vp` claim (VCDM 1.1) or of the payload (VCDM 2.0).
///
/// # Errors
///
/// As [`extract_issuer`], for the holder.
pub fn extract_holder(jwt: &Jwt) -> Result<Did, ValidationError> {
    let claims = decode_claims(jwt)?;
    let holder = claims
        .iss
        .clone()
        .or_else(|| property_id(&claims, "vp", "holder"))
        .ok_or(crate::vc::CredentialError::MissingClaim("iss"))?;
    Did::parse(&holder).map_err(|_| ValidationError::NotDid {
        role: "holder",
        id: holder,
    })
}

/// The identifier of `property` in the `container` claim (VCDM 1.1), or in the payload.
fn property_id(claims: &JwtClaims, container: &str, property: &str) -> Option<String> {
    let value = match claims.additional.get(container) {
        Some(container) => container.get(property)?,
        None => claims.additional.get(property)?,
    };
    claims::id_of(value).map(str::to_owned)
}

/// The claims set of `jwt`, unverified.
pub(super) fn decode_claims(jwt: &Jwt) -> Result<JwtClaims, ValidationError> {
    let jws = jwt.decode()?;
    serde_json::from_slice(jws.payload()).map_err(ValidationError::Payload)
}
