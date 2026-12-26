//! Validating an mdoc as its verifier or its holder (ISO/IEC 18013-5 §9.3.1 and §9.1.3).
//!
//! [`MdocValidator::validate`] checks what the issuer signed, in this order:
//!
//! 1. the signature is in an accepted algorithm and comes with a certificate chain;
//! 2. the certificate is one for signing mdocs of this type
//!    ([`MdocValidationOptions::extended_key_usage`]);
//! 3. the key resolver accepts the chain
//!    ([`X509Resolver`](crate::resolver::X509Resolver)), and the signature verifies under the
//!    key of its first certificate;
//! 4. the document type is the expected one, if one is expected;
//! 5. every disclosed element has the digest the issuer signed for it;
//! 6. the mdoc is valid now, and was signed while the certificate was valid;
//! 7. its status is good, as the [`StatusPolicy`] has it.
//!
//! [`MdocValidator::validate_presentation`] first checks what the device signed: the document
//! type is the one the issuer signed, the signature of the device key covers this exchange's
//! [`SessionTranscript`], and the issuer authorized the device key for the elements it added.
//!
//! # What is not checked
//!
//! - The certificate profile of ISO/IEC 18013-5 Annex B beyond the extended key usage, and
//!   revocation of certificates.
//! - That `issuing_country` and `issuing_jurisdiction` agree with the certificate's subject.
//! - A `deviceMac`: a presentation with one is refused ([`MdocValidationError::DeviceMac`]).

use super::cbor::Value;
use super::device_response::{DeviceAuth, DeviceNameSpaces, Document, SessionTranscript};
use super::issuer_signed::IssuerSigned;
use crate::cause::quoted;
use crate::jose::{
    AcceptedAlgorithms, DefaultVerifier, JwsAlgorithm, JwsVerifier, VerificationError,
};
use crate::resolver::{
    KeyReference, KeyRequest, KeyResolutionError, KeyResolver, KeyRole, X509Certificate, X509Error,
};
use crate::status_list::Status;
use crate::vc::Timestamp;
use crate::vc::validation::{
    CredentialStatus, StatusCheck, StatusPolicy, TimeOptions, ValidationError, check_statuses,
};

/// The document type of a mobile driving licence (ISO/IEC 18013-5 §7.1).
pub const MDL_DOC_TYPE: &str = "org.iso.18013.5.1.mDL";

/// The extended key usage of a certificate that signs mobile driving licences,
/// `id-mdl-kp-mdlDS` (ISO/IEC 18013-5 Annex B).
pub const MDL_DOCUMENT_SIGNER: &str = "1.0.18013.5.1.2";

/// Options of [`MdocValidator`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct MdocValidationOptions {
    /// The validation time and leeway.
    pub time: TimeOptions,
    /// What to do about a status that cannot be checked.
    pub status: StatusPolicy,
    /// The document type the mdoc must have, if one is required.
    pub doc_type: Option<String>,
    /// The algorithms the issuer may sign in; every one this crate knows by default.
    pub accepted_algorithms: AcceptedAlgorithms,
    /// The algorithms the device may sign in; every one this crate knows by default.
    pub accepted_device_algorithms: AcceptedAlgorithms,
    /// The extended key usage (an OID) the certificate of the issuer's key must have. Without
    /// one, a mobile driving licence ([`MDL_DOC_TYPE`]) needs [`MDL_DOCUMENT_SIGNER`], and an
    /// mdoc of another type needs none, as its type may define its own.
    ///
    /// It keeps a certificate that the trusted CA issued for something else, such as a web
    /// server, from issuing mdocs.
    pub extended_key_usage: Option<String>,
}

impl MdocValidationOptions {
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

    /// These options requiring the document type `doc_type`.
    #[must_use]
    pub fn with_doc_type(mut self, doc_type: impl Into<String>) -> Self {
        self.doc_type = Some(doc_type.into());
        self
    }

    /// These options accepting an issuer's signature in one of `algorithms` only.
    #[must_use]
    pub fn with_accepted_algorithms(mut self, algorithms: impl Into<AcceptedAlgorithms>) -> Self {
        self.accepted_algorithms = algorithms.into();
        self
    }

    /// These options accepting a device's signature in one of `algorithms` only.
    #[must_use]
    pub fn with_accepted_device_algorithms(
        mut self,
        algorithms: impl Into<AcceptedAlgorithms>,
    ) -> Self {
        self.accepted_device_algorithms = algorithms.into();
        self
    }

    /// These options requiring the extended key usage `oid`, in dotted decimal notation, of the
    /// certificate of the issuer's key; see
    /// [`extended_key_usage`](Self::extended_key_usage).
    #[must_use]
    pub fn with_extended_key_usage(mut self, oid: impl Into<String>) -> Self {
        self.extended_key_usage = Some(oid.into());
        self
    }
}

/// Why an mdoc did not validate.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum MdocValidationError {
    /// The mdoc is outside its validity period, or its status is not good.
    #[error(transparent)]
    Validation(#[from] ValidationError),
    /// The issuer's signature is in an algorithm the options do not accept.
    #[error("the issuer's algorithm `{0}` is not accepted")]
    DisallowedAlgorithm(JwsAlgorithm),
    /// The device's signature is in an algorithm the options do not accept.
    #[error("the device's algorithm `{0}` is not accepted")]
    DisallowedDeviceAlgorithm(JwsAlgorithm),
    /// The issuer's signature comes without a certificate chain in `x5chain`.
    #[error("the issuer's signature has no `x5chain`")]
    NoCertificateChain,
    /// The certificate of the issuer's key cannot be read.
    #[error("the issuer's certificate: {0}")]
    Certificate(#[from] X509Error),
    /// The certificate of the issuer's key is not one for signing this mdoc.
    #[error("the issuer's certificate lacks the extended key usage {0}")]
    ExtendedKeyUsage(String),
    /// The key resolver does not accept the certificate chain.
    #[error("the issuer's key: {0}")]
    KeyResolution(#[from] KeyResolutionError),
    /// The issuer's signature does not verify.
    #[error("the issuer's signature: {0}")]
    IssuerSignature(#[source] VerificationError),
    /// The document type is not the expected one: the one the options require, or for a
    /// presentation the one the issuer signed.
    #[error("the document type is {}, not {}", quoted(.found), quoted(.expected))]
    DocType {
        /// The document type expected.
        expected: String,
        /// The document type found.
        found: String,
    },
    /// An element does not have the digest the issuer signed for its digest id, or the issuer
    /// signed none.
    #[error(
        "element {} of namespace {} is not the one the issuer signed",
        quoted(.element),
        quoted(.name_space)
    )]
    Digest {
        /// The namespace.
        name_space: String,
        /// The element identifier.
        element: String,
    },
    /// The mdoc says it was signed at a time the certificate of the issuer's key was not valid.
    #[error("the mdoc was signed at {0}, when the issuer's certificate was not valid")]
    SignedOutsideCertificateValidity(Timestamp),
    /// The `status` of the mdoc cannot be read.
    #[error("the mdoc's `status` is not a status reference")]
    InvalidStatus,
    /// The device authenticated with a MAC, which this crate does not verify.
    #[error("the device authenticated with `deviceMac`, which is not supported")]
    DeviceMac,
    /// The device's signature carries a payload; it has to be detached.
    #[error("the device's signature is not detached")]
    AttachedPayload,
    /// The device's signature does not verify: it is by another key, or was made for another
    /// exchange.
    #[error("the device's signature: {0}")]
    DeviceSignature(#[source] VerificationError),
    /// The device signed an element the issuer did not authorize its key for.
    #[error(
        "the device may not sign element {} of namespace {}",
        quoted(.element),
        quoted(.name_space)
    )]
    UnauthorizedElement {
        /// The namespace.
        name_space: String,
        /// The element identifier.
        element: String,
    },
}

/// An mdoc whose issuer-signed part validated.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ValidatedMdoc {
    /// The issuer-signed part: the elements disclosed, and what the issuer signed.
    pub issuer_signed: IssuerSigned,
    /// The certificate chain the issuer's key was resolved from.
    pub issuer_key: KeyReference,
}

/// A presented mdoc that validated: the device's part too.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ValidatedMdocPresentation {
    /// The issuer-signed part.
    pub mdoc: ValidatedMdoc,
    /// The elements the device signed, each one the issuer authorized it for. The issuer does
    /// not vouch for their values.
    pub device_name_spaces: DeviceNameSpaces,
}

/// Validates mdocs; see the [module documentation](self) for the checks.
///
/// The resolver decides which issuers are trusted. It is given the certificate chain of the
/// issuer's signature ([`KeyReference::X509Chain`]).
///
/// # Examples
///
/// ```no_run
/// use identity_kit::jose::DefaultVerifier;
/// use identity_kit::mdoc::{
///     DeviceResponse, MdocValidationOptions, MdocValidator, SessionTranscript,
/// };
/// use identity_kit::resolver::X509Resolver;
///
/// # async fn verify(
/// #     issuer_ca: Vec<u8>,
/// #     response: &str,
/// #     transcript: SessionTranscript,
/// # ) -> Result<(), Box<dyn std::error::Error>> {
/// let validator = MdocValidator::new(X509Resolver::new([issuer_ca])?, DefaultVerifier);
/// let options = MdocValidationOptions::new().with_doc_type("org.iso.18013.5.1.mDL");
/// for document in DeviceResponse::from_base64url(response)?.documents() {
///     let presentation = validator
///         .validate_presentation(document, &transcript, &options)
///         .await?;
///     let claims = presentation.mdoc.issuer_signed.to_json()?;
/// }
/// # Ok(())
/// # }
/// ```
pub struct MdocValidator<R, V = DefaultVerifier> {
    resolver: R,
    verifier: V,
    status: Option<Box<dyn StatusCheck>>,
}

impl<R, V> core::fmt::Debug for MdocValidator<R, V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MdocValidator")
            .field("status", &self.status.is_some())
            .finish_non_exhaustive()
    }
}

impl<R: KeyResolver, V: JwsVerifier> MdocValidator<R, V> {
    /// A validator resolving issuer keys with `resolver` and verifying signatures with
    /// `verifier`, without a status check.
    pub fn new(resolver: R, verifier: V) -> Self {
        Self {
            resolver,
            verifier,
            status: None,
        }
    }

    /// This validator checking the `status` of an mdoc with `check`, which gets it as
    /// [`CredentialStatus::StatusClaim`].
    ///
    /// `StatusListCheck` of [`status_list`](crate::status_list) reads status lists in JWT
    /// form. An issuer of mdocs may offer the CWT form alone, for which that check fails, and
    /// so does the validation.
    #[must_use]
    pub fn with_status_check(mut self, check: impl StatusCheck + 'static) -> Self {
        self.status = Some(Box::new(check));
        self
    }

    /// Validates what the issuer signed, as the holder of a newly issued mdoc does.
    ///
    /// It says nothing about who presents the mdoc: a verifier uses
    /// [`validate_presentation`](Self::validate_presentation).
    ///
    /// # Errors
    ///
    /// The first [`MdocValidationError`] found, in the order the [module
    /// documentation](self) lists the checks.
    pub async fn validate(
        &self,
        mdoc: &IssuerSigned,
        options: &MdocValidationOptions,
    ) -> Result<ValidatedMdoc, MdocValidationError> {
        let mso = mdoc.mso();
        let issuer_auth = mdoc.issuer_auth();
        let algorithm = issuer_auth.algorithm();
        if !options.accepted_algorithms.accepts(algorithm) {
            return Err(MdocValidationError::DisallowedAlgorithm(algorithm));
        }
        let chain = issuer_auth
            .x5chain()
            .ok_or(MdocValidationError::NoCertificateChain)?;
        let certificate = X509Certificate::from_der(chain.first().map_or(&[][..], Vec::as_slice))?;
        let usage = match &options.extended_key_usage {
            Some(usage) => Some(usage.as_str()),
            None => (mso.doc_type == MDL_DOC_TYPE).then_some(MDL_DOCUMENT_SIGNER),
        };
        if let Some(usage) = usage
            && !certificate
                .extended_key_usage()?
                .iter()
                .any(|found| found == usage)
        {
            return Err(MdocValidationError::ExtendedKeyUsage(usage.to_owned()));
        }

        // One validation time for the key, the validity and the status.
        let time = options.time.pinned();
        let issuer_key = KeyReference::X509Chain(chain);
        let request = KeyRequest::new(&issuer_key, KeyRole::Issuer, time.now().unix_seconds());
        let key = self.resolver.resolve_key_for(&request).await?;
        issuer_auth
            .verify(
                issuer_auth.payload().unwrap_or_default(),
                key.key(),
                &self.verifier,
            )
            .map_err(MdocValidationError::IssuerSignature)?;

        if let Some(expected) = &options.doc_type {
            check_doc_type(expected, &mso.doc_type)?;
        }
        check_digests(mdoc)?;
        let validity = &mso.validity_info;
        time.check(
            Some(validity.valid_from),
            Some(validity.valid_until),
            Some(validity.signed),
        )?;
        let signed = validity.signed.unix_seconds();
        if signed < certificate.not_before() || signed > certificate.not_after() {
            return Err(MdocValidationError::SignedOutsideCertificateValidity(
                validity.signed,
            ));
        }
        self.check_status(mso.status.as_ref(), options.status, time)
            .await?;
        Ok(ValidatedMdoc {
            issuer_signed: mdoc.clone(),
            issuer_key,
        })
    }

    /// Validates `document`, presented in the exchange `transcript` describes.
    ///
    /// The transcript is what the verifier knows of the exchange. Never take it, or a part of
    /// it, from the response: it is what makes a replayed presentation fail.
    ///
    /// # Errors
    ///
    /// The first [`MdocValidationError`] found.
    pub async fn validate_presentation(
        &self,
        document: &Document,
        transcript: &SessionTranscript,
        options: &MdocValidationOptions,
    ) -> Result<ValidatedMdocPresentation, MdocValidationError> {
        let mso = document.issuer_signed().mso();
        check_doc_type(&mso.doc_type, document.doc_type())?;
        let DeviceAuth::Signature(signature) = document.device_auth() else {
            return Err(MdocValidationError::DeviceMac);
        };
        let algorithm = signature.algorithm();
        if !options.accepted_device_algorithms.accepts(algorithm) {
            return Err(MdocValidationError::DisallowedDeviceAlgorithm(algorithm));
        }
        if signature.payload().is_some() {
            return Err(MdocValidationError::AttachedPayload);
        }
        signature
            .verify(
                &document.device_authentication(transcript),
                &mso.device_key,
                &self.verifier,
            )
            .map_err(MdocValidationError::DeviceSignature)?;
        for (name_space, elements) in document.device_name_spaces().name_spaces() {
            for element in elements.keys() {
                if !mso.key_authorizations.authorizes(name_space, element) {
                    return Err(MdocValidationError::UnauthorizedElement {
                        name_space: name_space.clone(),
                        element: element.clone(),
                    });
                }
            }
        }
        Ok(ValidatedMdocPresentation {
            mdoc: self.validate(document.issuer_signed(), options).await?,
            device_name_spaces: document.device_name_spaces().clone(),
        })
    }

    async fn check_status(
        &self,
        status: Option<&Value>,
        policy: StatusPolicy,
        time: TimeOptions,
    ) -> Result<(), MdocValidationError> {
        let Some(status) = status.filter(|_| policy != StatusPolicy::SkipAll) else {
            return Ok(());
        };
        // The members are those of the JSON claim (Token Status List §6.2 and §6.3).
        let status: Status = status
            .to_json()
            .ok()
            .and_then(|status| serde_json::from_value(status).ok())
            .filter(|status: &Status| !status.is_empty())
            .ok_or(MdocValidationError::InvalidStatus)?;
        check_statuses(
            self.status.as_deref(),
            vec![CredentialStatus::StatusClaim(&status)],
            policy,
            time,
        )
        .await?;
        Ok(())
    }
}

fn check_doc_type(expected: &str, found: &str) -> Result<(), MdocValidationError> {
    if expected == found {
        Ok(())
    } else {
        Err(MdocValidationError::DocType {
            expected: expected.to_owned(),
            found: found.to_owned(),
        })
    }
}

fn check_digests(mdoc: &IssuerSigned) -> Result<(), MdocValidationError> {
    let mso = mdoc.mso();
    for (name_space, items) in mdoc.name_spaces() {
        let digests = mso.value_digests.get(name_space);
        for item in items {
            let signed = digests.and_then(|digests| digests.get(&item.digest_id()));
            let digest = mso.digest_algorithm.digest(&item.to_value().to_vec());
            if signed != Some(&digest) {
                return Err(MdocValidationError::Digest {
                    name_space: name_space.clone(),
                    element: item.element_identifier().to_owned(),
                });
            }
        }
    }
    Ok(())
}
