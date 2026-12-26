//! Why an mdoc could not be read, issued or presented.

use super::cbor::{CborError, Value};
use crate::cause::quoted;
use crate::jose::{JwkError, JwsAlgorithm, SignError};

/// An mdoc structure that cannot be read or built.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum MdocError {
    /// The bytes are not CBOR this crate reads.
    #[error(transparent)]
    Cbor(#[from] CborError),
    /// The text is not base64url without padding.
    #[error("the mdoc is not base64url: {0}")]
    Base64(String),
    /// A member of a structure is missing or is not of the type the CDDL of ISO/IEC 18013-5
    /// gives it.
    #[error("`{structure}` has no valid `{member}`")]
    Member {
        /// The structure, by its CDDL name.
        structure: &'static str,
        /// The member.
        member: &'static str,
    },
    /// A structure has a `version` whose major version is not 1.
    #[error("`{structure}` has version {}, not 1.x", quoted(.version))]
    UnsupportedVersion {
        /// The structure, by its CDDL name.
        structure: &'static str,
        /// The version it has.
        version: String,
    },
    /// A digest algorithm this crate does not know.
    #[error("digest algorithm {} is not supported", quoted(.0))]
    UnsupportedDigestAlgorithm(String),
    /// A COSE algorithm this crate does not verify mdocs with, by its number in the IANA
    /// registry or, for one named by text, its name.
    #[error("COSE algorithm {0} is not supported")]
    UnsupportedCoseAlgorithm(String),
    /// A signer's algorithm that mdocs are not signed with.
    #[error("algorithm `{0}` does not sign mdocs")]
    UnsupportedSigningAlgorithm(JwsAlgorithm),
    /// A `COSE_Sign1` header this crate refuses, for the reason given.
    #[error("COSE header: {0}")]
    Header(&'static str),
    /// The `COSE_Key` of the device is one this crate cannot use.
    #[error("device key: {0}")]
    DeviceKey(&'static str),
    /// A key is not a valid public key.
    #[error("device key: {0}")]
    Key(#[from] JwkError),
    /// One namespace holds the same element twice.
    #[error("element {} occurs twice in namespace {}", quoted(.element), quoted(.name_space))]
    DuplicateElement {
        /// The namespace.
        name_space: String,
        /// The element identifier.
        element: String,
    },
    /// The mdoc to issue holds no element.
    #[error("an mdoc needs at least one element")]
    NoElements,
    /// The issuer's signer has no certificate chain ([`Signer::x5c`](crate::jose::Signer::x5c)),
    /// which an mdoc has to carry.
    #[error("the signer has no certificate chain")]
    NoCertificateChain,
    /// Signing failed.
    #[error("signing: {0}")]
    Sign(#[from] SignError),
    /// The operating system gave no randomness.
    #[error("no randomness: {0}")]
    Randomness(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// The entries of `structure`, a CBOR map, read by member name.
pub(super) struct Members<'a> {
    pub(super) structure: &'static str,
    value: &'a Value,
}

impl<'a> Members<'a> {
    /// `value` as `structure`, which `within` (a structure and its member) holds.
    pub(super) fn new(
        structure: &'static str,
        value: &'a Value,
        within: (&'static str, &'static str),
    ) -> Result<Self, MdocError> {
        match value {
            Value::Map(_) => Ok(Self { structure, value }),
            _ => Err(MdocError::Member {
                structure: within.0,
                member: within.1,
            }),
        }
    }

    pub(super) fn optional(&self, member: &str) -> Option<&'a Value> {
        self.value.get(member)
    }

    pub(super) fn error(&self, member: &'static str) -> MdocError {
        MdocError::Member {
            structure: self.structure,
            member,
        }
    }

    /// The required `member`, read by `read`.
    pub(super) fn required<T>(
        &self,
        member: &'static str,
        read: impl FnOnce(&'a Value) -> Option<T>,
    ) -> Result<T, MdocError> {
        self.optional(member)
            .and_then(read)
            .ok_or_else(|| self.error(member))
    }

    /// The `version` member, whose major version must be 1.
    pub(super) fn version(&self) -> Result<String, MdocError> {
        let version = self.required("version", Value::as_text)?;
        match version.split_once('.') {
            Some(("1", minor))
                if !minor.is_empty() && minor.bytes().all(|byte| byte.is_ascii_digit()) =>
            {
                Ok(version.to_owned())
            }
            _ => Err(MdocError::UnsupportedVersion {
                structure: self.structure,
                version: version.to_owned(),
            }),
        }
    }
}
