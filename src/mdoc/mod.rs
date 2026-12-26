//! Mobile documents, mdocs (ISO/IEC 18013-5), the credential format `mso_mdoc` of OpenID4VCI
//! and OpenID4VP.
//!
//! An mdoc is CBOR signed with COSE. Its issuer signs a [`MobileSecurityObject`]: the digests
//! of the elements, the public key of the holder's device, the document type and the validity.
//! The holder discloses elements one by one ([`IssuerSigned::select`]) and proves possession of
//! the device key by signing the [`SessionTranscript`] of the exchange ([`Document::sign`]).
//!
//! - [`MdocBuilder`] issues an mdoc, [`IssuerSigned`] is what the holder gets.
//! - [`DeviceResponse`] carries what the holder presents.
//! - [`MdocValidator`] validates either, with the trust anchors of an
//!   [`X509Resolver`](crate::resolver::X509Resolver): the issuer of an mdoc is identified by
//!   its certificate and by nothing else.
//!
//! CBOR and COSE are implemented here as far as an mdoc needs them ([`cbor`]). Not supported
//! are authentication of the device with a MAC, the requests of a reader and the transport in
//! proximity (BLE, NFC, session encryption), and status lists in CWT form.

mod builder;
pub mod cbor;
mod cose;
mod device_response;
mod error;
mod issuer_signed;
mod mso;
pub mod validation;

pub use builder::MdocBuilder;
pub use cose::CoseSign1;
pub use device_response::{
    DeviceAuth, DeviceNameSpaces, DeviceResponse, Document, SessionTranscript,
};
pub use error::MdocError;
pub use issuer_signed::{IssuerSigned, IssuerSignedItem};
pub use mso::{DigestAlgorithm, KeyAuthorizations, MobileSecurityObject, ValidityInfo};
pub use validation::{
    MDL_DOC_TYPE, MDL_DOCUMENT_SIGNER, MdocValidationError, MdocValidationOptions, MdocValidator,
    ValidatedMdoc, ValidatedMdocPresentation,
};
