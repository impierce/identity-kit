//! The issuer-signed part of an mdoc: what an issuer hands out and a holder discloses from.

use core::fmt;

use indexmap::IndexMap;
use serde_json::{Map, Value as Json};

use super::cbor::{CborError, Value};
use super::cose::CoseSign1;
use super::error::{MdocError, Members};
use super::mso::MobileSecurityObject;
use crate::jose::base64url;

/// One element of an mdoc with the random value its digest is salted with
/// (`IssuerSignedItem`).
#[derive(Clone, PartialEq)]
pub struct IssuerSignedItem {
    /// The encoded item as received: the issuer's digest is over these bytes.
    encoded: Vec<u8>,
    digest_id: u64,
    element_identifier: String,
    element_value: Value,
}

impl IssuerSignedItem {
    pub(super) fn new(
        digest_id: u64,
        random: Vec<u8>,
        element_identifier: String,
        element_value: Value,
    ) -> Self {
        let encoded = Value::Map(vec![
            ("digestID".into(), digest_id.into()),
            ("random".into(), random.into()),
            (
                "elementIdentifier".into(),
                element_identifier.as_str().into(),
            ),
            ("elementValue".into(), element_value.clone()),
        ])
        .to_vec();
        Self {
            encoded,
            digest_id,
            element_identifier,
            element_value,
        }
    }

    fn from_encoded(encoded: &[u8]) -> Result<Self, MdocError> {
        let value = Value::from_slice(encoded)?;
        let members = Members::new("IssuerSignedItem", &value, ("IssuerSigned", "nameSpaces"))?;
        members.required("random", Value::as_bytes)?;
        Ok(Self {
            encoded: encoded.to_vec(),
            digest_id: members.required("digestID", Value::as_unsigned)?,
            element_identifier: members
                .required("elementIdentifier", Value::as_text)?
                .to_owned(),
            element_value: members.required("elementValue", Some)?.clone(),
        })
    }

    /// Which digest of its namespace is this item's.
    pub fn digest_id(&self) -> u64 {
        self.digest_id
    }

    /// The identifier of the element, such as `family_name`.
    pub fn element_identifier(&self) -> &str {
        &self.element_identifier
    }

    /// The value of the element.
    pub fn element_value(&self) -> &Value {
        &self.element_value
    }

    /// The item as `IssuerSignedItemBytes`, which its digest is over: the bytes received, in
    /// tag 24.
    pub(super) fn to_value(&self) -> Value {
        Value::encoded_cbor(self.encoded.clone())
    }
}

/// Without the random value, which with the digest confirms a guess of the element's value.
impl fmt::Debug for IssuerSignedItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuerSignedItem")
            .field("digest_id", &self.digest_id)
            .field("element_identifier", &self.element_identifier)
            .field("element_value", &self.element_value)
            .finish_non_exhaustive()
    }
}

/// The issuer-signed part of an mdoc (`IssuerSigned`, ISO/IEC 18013-5 §8.3.2.1.2.2): elements
/// by namespace, and the issuer's signature over their digests.
///
/// This is what OpenID4VCI issues in the format `mso_mdoc`, base64url-encoded
/// ([`from_base64url`](Self::from_base64url)). Reading one verifies nothing;
/// [`MdocValidator`](super::MdocValidator) does.
#[derive(Debug, Clone, PartialEq)]
pub struct IssuerSigned {
    name_spaces: IndexMap<String, Vec<IssuerSignedItem>>,
    issuer_auth: CoseSign1,
    mso: MobileSecurityObject,
}

impl IssuerSigned {
    pub(super) fn new(
        name_spaces: IndexMap<String, Vec<IssuerSignedItem>>,
        issuer_auth: CoseSign1,
        mso: MobileSecurityObject,
    ) -> Self {
        Self {
            name_spaces,
            issuer_auth,
            mso,
        }
    }

    /// Reads the CBOR encoding.
    ///
    /// # Errors
    ///
    /// An [`MdocError`] when `encoded` is not an `IssuerSigned` structure, its signature is in
    /// an algorithm this crate does not know, or a namespace has an element twice.
    pub fn from_cbor(encoded: &[u8]) -> Result<Self, MdocError> {
        Self::from_value(&Value::from_slice(encoded)?, ("mdoc", "IssuerSigned"))
    }

    /// Reads the base64url encoding (without padding) of the CBOR encoding, the `credential`
    /// of an OpenID4VCI response in the format `mso_mdoc`.
    ///
    /// # Errors
    ///
    /// [`MdocError::Base64`], and as [`from_cbor`](Self::from_cbor).
    pub fn from_base64url(encoded: &str) -> Result<Self, MdocError> {
        let encoded = base64url::decode(encoded).map_err(|e| MdocError::Base64(e.to_string()))?;
        Self::from_cbor(&encoded)
    }

    pub(super) fn from_value(
        value: &Value,
        within: (&'static str, &'static str),
    ) -> Result<Self, MdocError> {
        let members = Members::new("IssuerSigned", value, within)?;
        let mut name_spaces = IndexMap::new();
        if let Some(value) = members.optional("nameSpaces") {
            let invalid = || members.error("nameSpaces");
            for (name_space, items) in value.as_map().ok_or_else(invalid)? {
                let name_space = name_space.as_text().ok_or_else(invalid)?;
                let items = items
                    .as_array()
                    .filter(|items| !items.is_empty())
                    .ok_or_else(invalid)?
                    .iter()
                    .map(|item| {
                        item.as_encoded_cbor()
                            .ok_or_else(invalid)
                            .and_then(IssuerSignedItem::from_encoded)
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                check_unique(
                    name_space,
                    items.iter().map(IssuerSignedItem::element_identifier),
                )?;
                name_spaces.insert(name_space.to_owned(), items);
            }
        }
        let issuer_auth = CoseSign1::from_value(
            members.required("issuerAuth", Some)?,
            ("IssuerSigned", "issuerAuth"),
        )?;
        let payload = issuer_auth
            .payload()
            .ok_or_else(|| members.error("issuerAuth"))?;
        let mso = MobileSecurityObject::from_payload(payload)?;
        Ok(Self {
            name_spaces,
            issuer_auth,
            mso,
        })
    }

    pub(super) fn to_value(&self) -> Value {
        let mut entries = Vec::new();
        if !self.name_spaces.is_empty() {
            let name_spaces = self
                .name_spaces
                .iter()
                .map(|(name_space, items)| {
                    let items = items.iter().map(IssuerSignedItem::to_value).collect();
                    (name_space.as_str().into(), Value::Array(items))
                })
                .collect();
            entries.push(("nameSpaces".into(), Value::Map(name_spaces)));
        }
        entries.push(("issuerAuth".into(), self.issuer_auth.to_value()));
        Value::Map(entries)
    }

    /// The CBOR encoding.
    pub fn to_cbor(&self) -> Vec<u8> {
        self.to_value().to_vec()
    }

    /// The base64url encoding (without padding) of [`to_cbor`](Self::to_cbor).
    pub fn to_base64url(&self) -> String {
        base64url::encode(&self.to_cbor())
    }

    /// The elements by namespace.
    pub fn name_spaces(&self) -> &IndexMap<String, Vec<IssuerSignedItem>> {
        &self.name_spaces
    }

    /// The value of `element` in `name_space`, if this part of the mdoc has it.
    pub fn element(&self, name_space: &str, element: &str) -> Option<&Value> {
        self.name_spaces
            .get(name_space)?
            .iter()
            .find(|item| item.element_identifier == element)
            .map(|item| &item.element_value)
    }

    /// The issuer's signature, and the certificate chain of its key.
    pub fn issuer_auth(&self) -> &CoseSign1 {
        &self.issuer_auth
    }

    /// What the issuer signed.
    pub fn mso(&self) -> &MobileSecurityObject {
        &self.mso
    }

    /// The elements as JSON: an object of the namespaces, each an object of its elements, their
    /// values as [`Value::to_json`] gives them.
    ///
    /// # Errors
    ///
    /// As [`Value::to_json`].
    pub fn to_json(&self) -> Result<Map<String, Json>, CborError> {
        self.name_spaces
            .iter()
            .map(|(name_space, items)| {
                let elements = items
                    .iter()
                    .map(|item| {
                        Ok((
                            item.element_identifier.clone(),
                            item.element_value.to_json()?,
                        ))
                    })
                    .collect::<Result<Map<_, _>, CborError>>()?;
                Ok((name_space.clone(), Json::Object(elements)))
            })
            .collect()
    }

    /// This mdoc with only the elements `disclose` returns `true` for, given the namespace and
    /// the element identifier. The issuer's signature stays valid: it covers digests alone.
    #[must_use]
    pub fn select(&self, mut disclose: impl FnMut(&str, &str) -> bool) -> Self {
        let mut selected = self.clone();
        for (name_space, items) in &mut selected.name_spaces {
            items.retain(|item| disclose(name_space, &item.element_identifier));
        }
        selected.name_spaces.retain(|_, items| !items.is_empty());
        selected
    }
}

/// Checks that no element of a namespace occurs twice: two readers could pick two values.
pub(super) fn check_unique<'a>(
    name_space: &str,
    elements: impl Iterator<Item = &'a str>,
) -> Result<(), MdocError> {
    let mut seen = std::collections::HashSet::new();
    for element in elements {
        if !seen.insert(element) {
            return Err(MdocError::DuplicateElement {
                name_space: name_space.to_owned(),
                element: element.to_owned(),
            });
        }
    }
    Ok(())
}
