//! `JwsAlgorithm`: the digital signature algorithms this crate speaks, and
//! `AcceptedAlgorithms`: the ones a validator accepts.

use core::fmt;
use core::str::FromStr;
use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// A JWS digital signature algorithm (RFC 7518 §3.1, RFC 8037 §3.1, RFC 8812 §3.2, RFC 9964 §5).
///
/// Only asymmetric algorithms are listed: a DID controller signs with a private key and anyone
/// resolves the public key, so HMAC and `none` have no place here. Conversions to and from
/// [`jsonwebtoken::Algorithm`] are fallible in both directions because `jsonwebtoken` has HMAC
/// variants this type lacks and lacks [`ES256K`](Self::ES256K).
///
/// The `Display` and `FromStr` forms are the IANA "JSON Web Signature and Encryption Algorithms"
/// names, and the type serializes as that string.
///
/// # Examples
///
/// ```
/// use identity_kit::jose::JwsAlgorithm;
///
/// let alg: JwsAlgorithm = "ES256".parse()?;
/// assert_eq!(alg, JwsAlgorithm::ES256);
/// assert_eq!(alg.to_string(), "ES256");
/// assert_eq!(serde_json::to_string(&alg)?, "\"ES256\"");
///
/// assert!("HS256".parse::<JwsAlgorithm>().is_err());
/// assert!("none".parse::<JwsAlgorithm>().is_err());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[non_exhaustive]
pub enum JwsAlgorithm {
    /// EdDSA with Ed25519 (RFC 8037).
    EdDSA,
    /// ECDSA with P-256 and SHA-256 (RFC 7518 §3.4). Verification accepts `s` and `n - s`
    /// alike, as JOSE allows, so a JWS's bytes do not identify it; see
    /// [`DefaultVerifier`](super::DefaultVerifier).
    ES256,
    /// ECDSA with secp256k1 and SHA-256 (RFC 8812 §3.2). Verification accepts only the lower of
    /// `s` and `n - s`.
    ES256K,
    /// ECDSA with P-384 and SHA-384 (RFC 7518 §3.4).
    ES384,
    /// RSASSA-PKCS1-v1_5 with SHA-256 (RFC 7518 §3.3), with a key of at least 2048 bits.
    RS256,
    /// RSASSA-PSS with SHA-256 and MGF1 with SHA-256 (RFC 7518 §3.5), with a key of at least 2048 bits.
    PS256,
    /// ML-DSA-44 (FIPS 204, RFC 9964 §5): pure ML-DSA with an empty context string, an `AKP` key
    /// of 1312 bytes, 2420-byte signatures.
    #[serde(rename = "ML-DSA-44")]
    MlDsa44,
    /// ML-DSA-65 (FIPS 204, RFC 9964 §5): pure ML-DSA with an empty context string, an `AKP` key
    /// of 1952 bytes, 3309-byte signatures.
    #[serde(rename = "ML-DSA-65")]
    MlDsa65,
    /// ML-DSA-87 (FIPS 204, RFC 9964 §5): pure ML-DSA with an empty context string, an `AKP` key
    /// of 2592 bytes, 4627-byte signatures.
    #[serde(rename = "ML-DSA-87")]
    MlDsa87,
}

impl JwsAlgorithm {
    /// Every algorithm this type knows, in declaration order.
    pub const ALL: &'static [JwsAlgorithm] = &[
        Self::EdDSA,
        Self::ES256,
        Self::ES256K,
        Self::ES384,
        Self::RS256,
        Self::PS256,
        Self::MlDsa44,
        Self::MlDsa65,
        Self::MlDsa87,
    ];

    /// The IANA name, for example `ES256`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EdDSA => "EdDSA",
            Self::ES256 => "ES256",
            Self::ES256K => "ES256K",
            Self::ES384 => "ES384",
            Self::RS256 => "RS256",
            Self::PS256 => "PS256",
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    /// Whether this is an ECDSA algorithm, whose JWS signature is the raw `r || s` concatenation.
    pub const fn is_ecdsa(self) -> bool {
        matches!(self, Self::ES256 | Self::ES256K | Self::ES384)
    }

    /// The `kty` and `crv` of the keys this algorithm signs with (RFC 7518 §6, RFC 8037 §2,
    /// RFC 8812 §3.1, RFC 9964 §3); `crv` is `None` for `RSA` and `AKP` keys. An `AKP` key also
    /// names its algorithm in `alg`, which must be this one.
    ///
    /// This is the crate's one mapping from algorithm to key type: key specs, signers, key
    /// generation ([`KeyType::for_algorithm`](super::KeyType::for_algorithm)) and the key store
    /// test suite all decide with it.
    pub const fn jwk_type(self) -> (&'static str, Option<&'static str>) {
        match self {
            Self::EdDSA => ("OKP", Some("Ed25519")),
            Self::ES256 => ("EC", Some("P-256")),
            Self::ES256K => ("EC", Some("secp256k1")),
            Self::ES384 => ("EC", Some("P-384")),
            Self::RS256 | Self::PS256 => ("RSA", None),
            Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87 => ("AKP", None),
        }
    }
}

impl fmt::Display for JwsAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An algorithm name that is not a [`JwsAlgorithm`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown or unsupported JWS algorithm `{0}`")]
pub struct UnknownAlgorithm(String);

impl UnknownAlgorithm {
    /// The rejected name.
    pub fn name(&self) -> &str {
        &self.0
    }
}

impl FromStr for JwsAlgorithm {
    type Err = UnknownAlgorithm;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|alg| alg.as_str() == s)
            .ok_or_else(|| UnknownAlgorithm(s.to_owned()))
    }
}

impl TryFrom<jsonwebtoken::Algorithm> for JwsAlgorithm {
    type Error = UnknownAlgorithm;

    /// Fails for the HMAC algorithms and the SHA-384/SHA-512 RSA variants.
    fn try_from(alg: jsonwebtoken::Algorithm) -> Result<Self, Self::Error> {
        use jsonwebtoken::Algorithm as A;
        match alg {
            A::EdDSA => Ok(Self::EdDSA),
            A::ES256 => Ok(Self::ES256),
            A::ES384 => Ok(Self::ES384),
            A::RS256 => Ok(Self::RS256),
            A::PS256 => Ok(Self::PS256),
            other => Err(UnknownAlgorithm(format!("{other:?}"))),
        }
    }
}

impl TryFrom<JwsAlgorithm> for jsonwebtoken::Algorithm {
    type Error = UnknownAlgorithm;

    /// Fails for [`JwsAlgorithm::ES256K`] and the ML-DSA algorithms, which `jsonwebtoken` does not
    /// implement.
    fn try_from(alg: JwsAlgorithm) -> Result<Self, Self::Error> {
        match alg {
            JwsAlgorithm::EdDSA => Ok(Self::EdDSA),
            JwsAlgorithm::ES256 => Ok(Self::ES256),
            JwsAlgorithm::ES384 => Ok(Self::ES384),
            JwsAlgorithm::RS256 => Ok(Self::RS256),
            JwsAlgorithm::PS256 => Ok(Self::PS256),
            other => Err(UnknownAlgorithm(other.as_str().to_owned())),
        }
    }
}

/// The JWS algorithms a validator accepts a signature in: every algorithm, or the listed ones
/// only.
///
/// A validator holds the `alg` of a JWS to its list as soon as it has decoded the header: for a
/// signature in an algorithm outside the list no key is resolved and nothing is verified. Its
/// claims are not read either, except where a validator checks the party first: a linked
/// presentation of another DID and a domain linkage credential of another origin are reported
/// as such whatever their algorithm. A
/// verifier that announces the algorithms it supports (the `alg_values` of OpenID4VP, say)
/// hands the same list to the validator.
///
/// The list governs the `alg` of the JWS and nothing else. The certificates of an `x5c` chain
/// are signed in algorithms of their own, which are the business of the
/// `X509Resolver` that validates the chain: an ES256 token
/// under a list of ES256 alone is accepted whatever algorithm its issuer's certificate was
/// signed in.
///
/// The lists hold [`JwsAlgorithm`]s, the `alg` names this crate knows. A token whose `alg` is
/// any other name is refused when it is decoded
/// ([`JwsError::UnsupportedAlgorithm`](super::JwsError::UnsupportedAlgorithm)), before any list
/// is asked. Among the names a verifier may announce, the fully-specified `Ed25519` and `Ed448`
/// of RFC 9864 have no counterpart here: this crate signs and verifies Ed25519 under the name
/// `EdDSA` (RFC 8037) only.
///
/// # Empty lists
///
/// The default accepts every algorithm. A list accepts its members only, and an empty list
/// accepts nothing: a list computed from a configuration or from an intersection that came out
/// empty refuses every signature, it does not fall back to accepting all of them. The older
/// `JwtValidationOptions::algorithms` of `resolver` is the other way around: it is a plain set,
/// and an empty set there accepts every algorithm. Do not hand one to the other unchanged.
///
/// A list of every algorithm ([`JwsAlgorithm::ALL`]) accepts what [`any`](Self::any) accepts
/// today and is not equal to it: it stays the same list when this crate learns another
/// algorithm.
///
/// # Conversions
///
/// An array, a slice or a `Vec` of algorithms converts into the list of them, which is what
/// the `with_accepted_algorithms` builders of the validation options take. An `Option` does
/// not, so that an unset configuration value cannot be read as the empty list:
///
/// ```compile_fail
/// use identity_kit::jose::{AcceptedAlgorithms, JwsAlgorithm};
///
/// let configured: Option<JwsAlgorithm> = None;
/// let accepted = AcceptedAlgorithms::from(configured);
/// ```
///
/// # Examples
///
/// ```
/// use identity_kit::jose::{AcceptedAlgorithms, JwsAlgorithm};
///
/// let any = AcceptedAlgorithms::any();
/// assert!(any.accepts(JwsAlgorithm::ES256) && !any.is_restricted());
/// assert_eq!(any, AcceptedAlgorithms::default());
///
/// let listed = AcceptedAlgorithms::only([JwsAlgorithm::ES256, JwsAlgorithm::MlDsa65]);
/// assert!(listed.accepts(JwsAlgorithm::MlDsa65));
/// assert!(!listed.accepts(JwsAlgorithm::EdDSA));
/// assert_eq!(listed, [JwsAlgorithm::MlDsa65, JwsAlgorithm::ES256].into());
///
/// let none = AcceptedAlgorithms::only([]);
/// assert!(JwsAlgorithm::ALL.iter().all(|alg| !none.accepts(*alg)));
///
/// let all = AcceptedAlgorithms::from(JwsAlgorithm::ALL);
/// assert!(JwsAlgorithm::ALL.iter().all(|alg| all.accepts(*alg)));
/// assert_ne!(all, any);
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct AcceptedAlgorithms(Option<BTreeSet<JwsAlgorithm>>);

impl AcceptedAlgorithms {
    /// Every algorithm is accepted; the default.
    pub const fn any() -> Self {
        Self(None)
    }

    /// Only `algorithms` are accepted; none at all when it is empty.
    pub fn only(algorithms: impl IntoIterator<Item = JwsAlgorithm>) -> Self {
        Self(Some(algorithms.into_iter().collect()))
    }

    /// Whether a signature in `alg` is accepted.
    pub fn accepts(&self, alg: JwsAlgorithm) -> bool {
        self.0.as_ref().is_none_or(|listed| listed.contains(&alg))
    }

    /// Whether there is a list, even an empty one.
    pub const fn is_restricted(&self) -> bool {
        self.0.is_some()
    }

    /// The list, or `None` when every algorithm is accepted.
    pub const fn algorithms(&self) -> Option<&BTreeSet<JwsAlgorithm>> {
        self.0.as_ref()
    }
}

impl FromIterator<JwsAlgorithm> for AcceptedAlgorithms {
    /// As [`AcceptedAlgorithms::only`].
    fn from_iter<I: IntoIterator<Item = JwsAlgorithm>>(algorithms: I) -> Self {
        Self::only(algorithms)
    }
}

impl<const N: usize> From<[JwsAlgorithm; N]> for AcceptedAlgorithms {
    /// As [`AcceptedAlgorithms::only`]: no algorithm for an empty array.
    fn from(algorithms: [JwsAlgorithm; N]) -> Self {
        Self::only(algorithms)
    }
}

impl<const N: usize> From<&[JwsAlgorithm; N]> for AcceptedAlgorithms {
    /// As [`AcceptedAlgorithms::only`]: no algorithm for an empty array.
    fn from(algorithms: &[JwsAlgorithm; N]) -> Self {
        Self::only(algorithms.iter().copied())
    }
}

impl From<&[JwsAlgorithm]> for AcceptedAlgorithms {
    /// As [`AcceptedAlgorithms::only`]: no algorithm for an empty slice.
    fn from(algorithms: &[JwsAlgorithm]) -> Self {
        Self::only(algorithms.iter().copied())
    }
}

impl From<Vec<JwsAlgorithm>> for AcceptedAlgorithms {
    /// As [`AcceptedAlgorithms::only`]: no algorithm for an empty `Vec`.
    fn from(algorithms: Vec<JwsAlgorithm>) -> Self {
        Self::only(algorithms)
    }
}
