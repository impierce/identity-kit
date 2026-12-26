//! What a holder presents: documents signed by the device (ISO/IEC 18013-5 §8.3.2.1.2.2 and
//! §9.1.3).

use indexmap::IndexMap;

use super::cbor::Value;
use super::cose::CoseSign1;
use super::error::{MdocError, Members};
use super::issuer_signed::IssuerSigned;
use crate::jose::{Signer, base64url};

/// The version of the `DeviceResponse` structures written.
const VERSION: &str = "1.0";

/// What a presentation is bound to (`SessionTranscript`): the exchange it is made in, so that
/// it cannot be replayed in another one.
///
/// The transcript is the array `[DeviceEngagementBytes, EReaderKeyBytes, Handover]`. The
/// protocol that carries the presentation defines its content; for OpenID4VP that is
/// Appendix B.2.6 of its specification, and the first two elements are `null`
/// ([`with_handover`](Self::with_handover)).
#[derive(Debug, Clone, PartialEq)]
pub struct SessionTranscript(Value);

impl SessionTranscript {
    /// The transcript `[null, null, handover]` of a protocol without device engagement.
    pub fn with_handover(handover: Value) -> Self {
        Self(Value::Array(vec![Value::Null, Value::Null, handover]))
    }

    /// Reads the CBOR encoding.
    ///
    /// # Errors
    ///
    /// An [`MdocError`] when `encoded` is not an array of three elements.
    pub fn from_cbor(encoded: &[u8]) -> Result<Self, MdocError> {
        match Value::from_slice(encoded)? {
            Value::Array(elements) if elements.len() == 3 => Ok(Self(Value::Array(elements))),
            _ => Err(MdocError::Member {
                structure: "SessionTranscript",
                member: "Handover",
            }),
        }
    }

    /// The CBOR encoding.
    pub fn to_cbor(&self) -> Vec<u8> {
        self.0.to_vec()
    }

    /// `DeviceAuthenticationBytes`, which the device signs.
    fn device_authentication(&self, doc_type: &str, name_spaces: &DeviceNameSpaces) -> Vec<u8> {
        let authentication = Value::Array(vec![
            "DeviceAuthentication".into(),
            self.0.clone(),
            doc_type.into(),
            name_spaces.to_value(),
        ]);
        Value::encoded_cbor(authentication.to_vec()).to_vec()
    }
}

/// The elements the device signs itself, by namespace (`DeviceNameSpaces`). A verifier accepts
/// one only when the issuer authorized the device key for it
/// ([`KeyAuthorizations`](super::KeyAuthorizations)).
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceNameSpaces {
    /// The encoded map as received: the device's signature is over these bytes.
    encoded: Vec<u8>,
    name_spaces: IndexMap<String, IndexMap<String, Value>>,
}

impl Default for DeviceNameSpaces {
    fn default() -> Self {
        Self::new()
    }
}

impl DeviceNameSpaces {
    /// No element.
    pub fn new() -> Self {
        Self::encode(IndexMap::new())
    }

    /// These elements and `element` of `name_space`, which replaces an earlier value.
    #[must_use]
    pub fn with_element(
        self,
        name_space: impl Into<String>,
        element: impl Into<String>,
        value: impl Into<Value>,
    ) -> Self {
        let mut name_spaces = self.name_spaces;
        name_spaces
            .entry(name_space.into())
            .or_default()
            .insert(element.into(), value.into());
        Self::encode(name_spaces)
    }

    fn encode(name_spaces: IndexMap<String, IndexMap<String, Value>>) -> Self {
        let encoded = Value::Map(
            name_spaces
                .iter()
                .map(|(name_space, elements)| {
                    let elements = elements
                        .iter()
                        .map(|(element, value)| (element.as_str().into(), value.clone()))
                        .collect();
                    (name_space.as_str().into(), Value::Map(elements))
                })
                .collect(),
        )
        .to_vec();
        Self {
            encoded,
            name_spaces,
        }
    }

    /// Reads the content of `DeviceNameSpacesBytes`; `None` when it is not a map of namespaces
    /// to non-empty maps of elements.
    fn from_encoded(encoded: &[u8]) -> Result<Option<Self>, MdocError> {
        let value = Value::from_slice(encoded)?;
        let name_spaces = value.as_map().and_then(|entries| {
            entries
                .iter()
                .map(|(name_space, elements)| {
                    let elements = elements
                        .as_map()
                        .filter(|elements| !elements.is_empty())?
                        .iter()
                        .map(|(element, value)| {
                            Some((element.as_text()?.to_owned(), value.clone()))
                        })
                        .collect::<Option<_>>()?;
                    Some((name_space.as_text()?.to_owned(), elements))
                })
                .collect::<Option<_>>()
        });
        Ok(name_spaces.map(|name_spaces| Self {
            encoded: encoded.to_vec(),
            name_spaces,
        }))
    }

    fn to_value(&self) -> Value {
        Value::encoded_cbor(self.encoded.clone())
    }

    /// The elements by namespace.
    pub fn name_spaces(&self) -> &IndexMap<String, IndexMap<String, Value>> {
        &self.name_spaces
    }
}

/// How the device authenticated a document (`DeviceAuth`).
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum DeviceAuth {
    /// A signature with the device key.
    Signature(CoseSign1),
    /// A MAC under a key agreed with the reader (`COSE_Mac0`), carried as received. This crate
    /// does not verify it.
    Mac(Value),
}

/// One presented mdoc (`Document`).
#[derive(Debug, Clone, PartialEq)]
pub struct Document {
    doc_type: String,
    issuer_signed: IssuerSigned,
    device_name_spaces: DeviceNameSpaces,
    device_auth: DeviceAuth,
}

impl Document {
    /// Presents `issuer_signed` in the exchange `transcript` describes, signed with `signer`,
    /// which holds the device key. The elements to disclose are chosen before
    /// ([`IssuerSigned::select`]); `device_name_spaces` are the elements the device adds.
    ///
    /// # Errors
    ///
    /// [`MdocError::UnsupportedSigningAlgorithm`] for a signer whose algorithm mdocs are not
    /// signed with, and [`MdocError::Sign`] when it fails.
    pub async fn sign(
        issuer_signed: IssuerSigned,
        device_name_spaces: DeviceNameSpaces,
        transcript: &SessionTranscript,
        signer: &(impl Signer + ?Sized),
    ) -> Result<Self, MdocError> {
        let doc_type = issuer_signed.mso().doc_type.clone();
        let payload = transcript.device_authentication(&doc_type, &device_name_spaces);
        let signature = CoseSign1::sign(payload, true, None, signer).await?;
        Ok(Self {
            doc_type,
            issuer_signed,
            device_name_spaces,
            device_auth: DeviceAuth::Signature(signature),
        })
    }

    fn from_value(value: &Value) -> Result<Self, MdocError> {
        let members = Members::new("Document", value, ("DeviceResponse", "documents"))?;
        let device_signed = Members::new(
            "DeviceSigned",
            members.required("deviceSigned", Some)?,
            ("Document", "deviceSigned"),
        )?;
        let device_name_spaces = DeviceNameSpaces::from_encoded(
            device_signed.required("nameSpaces", Value::as_encoded_cbor)?,
        )?
        .ok_or_else(|| device_signed.error("nameSpaces"))?;
        let device_auth = Members::new(
            "DeviceAuth",
            device_signed.required("deviceAuth", Some)?,
            ("DeviceSigned", "deviceAuth"),
        )?;
        // One or the other (`//` in the CDDL).
        let device_auth = match (
            device_auth.optional("deviceSignature"),
            device_auth.optional("deviceMac"),
        ) {
            (Some(signature), None) => DeviceAuth::Signature(CoseSign1::from_value(
                signature,
                ("DeviceAuth", "deviceSignature"),
            )?),
            (None, Some(mac)) => DeviceAuth::Mac(mac.clone()),
            _ => return Err(device_auth.error("deviceSignature")),
        };
        Ok(Self {
            doc_type: members.required("docType", Value::as_text)?.to_owned(),
            issuer_signed: IssuerSigned::from_value(
                members.required("issuerSigned", Some)?,
                ("Document", "issuerSigned"),
            )?,
            device_name_spaces,
            device_auth,
        })
    }

    fn to_value(&self) -> Value {
        let device_auth = match &self.device_auth {
            DeviceAuth::Signature(signature) => ("deviceSignature".into(), signature.to_value()),
            DeviceAuth::Mac(mac) => ("deviceMac".into(), mac.clone()),
        };
        Value::Map(vec![
            ("docType".into(), self.doc_type.as_str().into()),
            ("issuerSigned".into(), self.issuer_signed.to_value()),
            (
                "deviceSigned".into(),
                Value::Map(vec![
                    ("nameSpaces".into(), self.device_name_spaces.to_value()),
                    ("deviceAuth".into(), Value::Map(vec![device_auth])),
                ]),
            ),
        ])
    }

    /// The document type the presentation names. Validation compares it with the one the
    /// issuer signed.
    pub fn doc_type(&self) -> &str {
        &self.doc_type
    }

    /// The issuer-signed part, with the disclosed elements.
    pub fn issuer_signed(&self) -> &IssuerSigned {
        &self.issuer_signed
    }

    /// The elements the device signed.
    pub fn device_name_spaces(&self) -> &DeviceNameSpaces {
        &self.device_name_spaces
    }

    /// How the device authenticated.
    pub fn device_auth(&self) -> &DeviceAuth {
        &self.device_auth
    }

    /// What the device's signature is over in the exchange `transcript` describes.
    pub(super) fn device_authentication(&self, transcript: &SessionTranscript) -> Vec<u8> {
        transcript.device_authentication(&self.doc_type, &self.device_name_spaces)
    }
}

/// A response to a request for mdocs (`DeviceResponse`), the `vp_token` entry of OpenID4VP in
/// the format `mso_mdoc` when base64url-encoded.
///
/// `documentErrors` are read over and not kept.
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceResponse {
    documents: Vec<Document>,
    status: u64,
}

impl DeviceResponse {
    /// The response with `documents` and status 0, "OK".
    pub fn new(documents: Vec<Document>) -> Self {
        Self {
            documents,
            status: 0,
        }
    }

    /// Reads the CBOR encoding. Nothing is verified;
    /// [`MdocValidator`](super::MdocValidator) does that for each document.
    ///
    /// # Errors
    ///
    /// An [`MdocError`] when `encoded` is not a `DeviceResponse` of version 1.x.
    pub fn from_cbor(encoded: &[u8]) -> Result<Self, MdocError> {
        let value = Value::from_slice(encoded)?;
        let members = Members::new("DeviceResponse", &value, ("mdoc", "DeviceResponse"))?;
        members.version()?;
        let documents = match members.optional("documents") {
            Some(documents) => documents
                .as_array()
                .ok_or_else(|| members.error("documents"))?
                .iter()
                .map(Document::from_value)
                .collect::<Result<_, _>>()?,
            None => Vec::new(),
        };
        Ok(Self {
            documents,
            status: members.required("status", Value::as_unsigned)?,
        })
    }

    /// Reads the base64url encoding (without padding) of the CBOR encoding.
    ///
    /// # Errors
    ///
    /// [`MdocError::Base64`], and as [`from_cbor`](Self::from_cbor).
    pub fn from_base64url(encoded: &str) -> Result<Self, MdocError> {
        let encoded = base64url::decode(encoded).map_err(|e| MdocError::Base64(e.to_string()))?;
        Self::from_cbor(&encoded)
    }

    /// The CBOR encoding.
    pub fn to_cbor(&self) -> Vec<u8> {
        let mut entries = vec![("version".into(), VERSION.into())];
        if !self.documents.is_empty() {
            let documents = self.documents.iter().map(Document::to_value).collect();
            entries.push(("documents".into(), Value::Array(documents)));
        }
        entries.push(("status".into(), self.status.into()));
        Value::Map(entries).to_vec()
    }

    /// The base64url encoding (without padding) of [`to_cbor`](Self::to_cbor).
    pub fn to_base64url(&self) -> String {
        base64url::encode(&self.to_cbor())
    }

    /// The presented mdocs.
    pub fn documents(&self) -> &[Document] {
        &self.documents
    }

    /// The status of the response: 0 is "OK", anything else says why documents are missing.
    pub fn status(&self) -> u64 {
        self.status
    }
}
