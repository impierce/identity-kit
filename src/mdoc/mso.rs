//! The Mobile Security Object: what the issuer of an mdoc signs (ISO/IEC 18013-5 §9.1.2.4).

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest as _, Sha256, Sha384, Sha512};

use super::cbor::Value;
use super::cose::{key_from_cose, key_to_cose};
use super::error::{MdocError, Members};
use crate::jose::Jwk;
use crate::vc::Timestamp;

/// The tag of a date-time text (RFC 8949 §3.4.1), `tdate` in CDDL.
const TAG_DATE_TIME: u64 = 0;

/// The algorithm of the digests of an mdoc's elements.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DigestAlgorithm {
    /// SHA-256, the one HAIP requires support for.
    #[default]
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

impl DigestAlgorithm {
    /// The name ISO/IEC 18013-5 gives the algorithm.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "SHA-256",
            Self::Sha384 => "SHA-384",
            Self::Sha512 => "SHA-512",
        }
    }

    fn parse(name: &str) -> Result<Self, MdocError> {
        [Self::Sha256, Self::Sha384, Self::Sha512]
            .into_iter()
            .find(|algorithm| algorithm.as_str() == name)
            .ok_or_else(|| MdocError::UnsupportedDigestAlgorithm(name.to_owned()))
    }

    /// The digest of `data`.
    ///
    /// Protocols that carry mdocs need one too: the `Handover` of OpenID4VP 1.0 Appendix B.2.6
    /// is a SHA-256 digest.
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
            Self::Sha512 => Sha512::digest(data).to_vec(),
        }
    }
}

/// When an mdoc was signed and is valid (`ValidityInfo`).
///
/// ISO/IEC 18013-5 has these times in whole seconds, so a fraction is dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ValidityInfo {
    /// When the Mobile Security Object was signed.
    pub signed: Timestamp,
    /// From when on it is valid.
    pub valid_from: Timestamp,
    /// Until when it is valid.
    pub valid_until: Timestamp,
    /// When the issuer expects to sign it again, if it says so.
    pub expected_update: Option<Timestamp>,
}

impl ValidityInfo {
    /// Signed at `signed`, and valid from then until `valid_until`.
    pub fn new(signed: Timestamp, valid_until: Timestamp) -> Self {
        Self {
            signed: whole_seconds(signed),
            valid_from: whole_seconds(signed),
            valid_until: whole_seconds(valid_until),
            expected_update: None,
        }
    }

    /// This validity starting at `valid_from`.
    #[must_use]
    pub fn with_valid_from(mut self, valid_from: Timestamp) -> Self {
        self.valid_from = whole_seconds(valid_from);
        self
    }

    /// This validity with the time the issuer expects to sign the mdoc again.
    #[must_use]
    pub fn with_expected_update(mut self, expected_update: Timestamp) -> Self {
        self.expected_update = Some(whole_seconds(expected_update));
        self
    }

    fn from_value(value: &Value) -> Result<Self, MdocError> {
        let members = Members::new(
            "ValidityInfo",
            value,
            ("MobileSecurityObject", "validityInfo"),
        )?;
        Ok(Self {
            signed: members.required("signed", date_time)?,
            valid_from: members.required("validFrom", date_time)?,
            valid_until: members.required("validUntil", date_time)?,
            expected_update: members
                .optional("expectedUpdate")
                .map(|value| date_time(value).ok_or_else(|| members.error("expectedUpdate")))
                .transpose()?,
        })
    }

    fn to_value(self) -> Value {
        let date_time = |time: Timestamp| {
            Value::Tag(
                TAG_DATE_TIME,
                Box::new(whole_seconds(time).to_string().into()),
            )
        };
        let mut entries = vec![
            ("signed".into(), date_time(self.signed)),
            ("validFrom".into(), date_time(self.valid_from)),
            ("validUntil".into(), date_time(self.valid_until)),
        ];
        entries.extend(
            self.expected_update
                .map(|time| ("expectedUpdate".into(), date_time(time))),
        );
        Value::Map(entries)
    }
}

fn whole_seconds(time: Timestamp) -> Timestamp {
    Timestamp::from_unix_seconds(time.unix_seconds()).unwrap_or(time)
}

fn date_time(value: &Value) -> Option<Timestamp> {
    match value {
        Value::Tag(TAG_DATE_TIME, text) => text.as_text()?.parse().ok(),
        _ => None,
    }
}

/// The elements a device key may sign itself (`KeyAuthorizations`); none by default.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyAuthorizations {
    name_spaces: BTreeSet<String>,
    data_elements: BTreeMap<String, BTreeSet<String>>,
}

impl KeyAuthorizations {
    /// No element.
    pub fn new() -> Self {
        Self::default()
    }

    /// These authorizations and every element of `name_space`.
    #[must_use]
    pub fn with_name_space(mut self, name_space: impl Into<String>) -> Self {
        self.name_spaces.insert(name_space.into());
        self
    }

    /// These authorizations and `element` of `name_space`.
    #[must_use]
    pub fn with_element(
        mut self,
        name_space: impl Into<String>,
        element: impl Into<String>,
    ) -> Self {
        self.data_elements
            .entry(name_space.into())
            .or_default()
            .insert(element.into());
        self
    }

    /// Whether the device key may sign `element` of `name_space`.
    pub fn authorizes(&self, name_space: &str, element: &str) -> bool {
        self.name_spaces.contains(name_space)
            || self
                .data_elements
                .get(name_space)
                .is_some_and(|elements| elements.contains(element))
    }

    fn is_empty(&self) -> bool {
        self.name_spaces.is_empty() && self.data_elements.is_empty()
    }

    fn from_value(value: &Value) -> Result<Self, MdocError> {
        let members = Members::new(
            "KeyAuthorizations",
            value,
            ("DeviceKeyInfo", "keyAuthorizations"),
        )?;
        let name_spaces = match members.optional("nameSpaces") {
            Some(value) => texts(value).ok_or_else(|| members.error("nameSpaces"))?,
            None => BTreeSet::new(),
        };
        let data_elements = match members.optional("dataElements") {
            Some(value) => value
                .as_map()
                .and_then(|entries| {
                    entries
                        .iter()
                        .map(|(name, elements)| {
                            Some((name.as_text()?.to_owned(), texts(elements)?))
                        })
                        .collect::<Option<_>>()
                })
                .ok_or_else(|| members.error("dataElements"))?,
            None => BTreeMap::new(),
        };
        Ok(Self {
            name_spaces,
            data_elements,
        })
    }

    fn to_value(&self) -> Value {
        let texts = |texts: &BTreeSet<String>| {
            Value::Array(texts.iter().map(|text| text.as_str().into()).collect())
        };
        let mut entries = Vec::new();
        if !self.name_spaces.is_empty() {
            entries.push(("nameSpaces".into(), texts(&self.name_spaces)));
        }
        if !self.data_elements.is_empty() {
            let elements = self
                .data_elements
                .iter()
                .map(|(name_space, elements)| (name_space.as_str().into(), texts(elements)))
                .collect();
            entries.push(("dataElements".into(), Value::Map(elements)));
        }
        Value::Map(entries)
    }
}

fn texts(value: &Value) -> Option<BTreeSet<String>> {
    value
        .as_array()?
        .iter()
        .map(|text| text.as_text().map(str::to_owned))
        .collect()
}

/// The Mobile Security Object of an mdoc: the digests of its elements, the key of its device,
/// its type and its validity.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct MobileSecurityObject {
    /// The version of the structure, 1.x.
    pub version: String,
    /// The algorithm of the digests.
    pub digest_algorithm: DigestAlgorithm,
    /// The digest of every element of the mdoc, disclosed or not, by namespace and digest id.
    pub value_digests: BTreeMap<String, BTreeMap<u64, Vec<u8>>>,
    /// The public key the device authenticates with.
    pub device_key: Jwk,
    /// The elements the device key may sign itself.
    pub key_authorizations: KeyAuthorizations,
    /// The document type, such as `org.iso.18013.5.1.mDL`.
    pub doc_type: String,
    /// When the mdoc was signed and is valid.
    pub validity_info: ValidityInfo,
    /// The reference to the status of the mdoc, if it has one.
    pub status: Option<Value>,
}

impl MobileSecurityObject {
    /// Reads the payload of the issuer's signature, `#6.24(bstr .cbor MobileSecurityObject)`.
    pub(super) fn from_payload(payload: &[u8]) -> Result<Self, MdocError> {
        const WITHIN: (&str, &str) = ("IssuerAuth", "MobileSecurityObjectBytes");
        let payload = Value::from_slice(payload)?;
        let encoded = payload.as_encoded_cbor().ok_or(MdocError::Member {
            structure: WITHIN.0,
            member: WITHIN.1,
        })?;
        let value = Value::from_slice(encoded)?;
        let members = Members::new("MobileSecurityObject", &value, WITHIN)?;
        let device_key_info = Members::new(
            "DeviceKeyInfo",
            members.required("deviceKeyInfo", Some)?,
            ("MobileSecurityObject", "deviceKeyInfo"),
        )?;
        Ok(Self {
            version: members.version()?,
            digest_algorithm: DigestAlgorithm::parse(
                members.required("digestAlgorithm", Value::as_text)?,
            )?,
            value_digests: members.required("valueDigests", value_digests)?,
            device_key: key_from_cose(device_key_info.required("deviceKey", Some)?)?,
            key_authorizations: device_key_info
                .optional("keyAuthorizations")
                .map(KeyAuthorizations::from_value)
                .transpose()?
                .unwrap_or_default(),
            doc_type: members.required("docType", Value::as_text)?.to_owned(),
            validity_info: ValidityInfo::from_value(members.required("validityInfo", Some)?)?,
            status: members.optional("status").cloned(),
        })
    }

    /// The payload of the issuer's signature.
    pub(super) fn to_payload(&self) -> Result<Vec<u8>, MdocError> {
        let digests = self
            .value_digests
            .iter()
            .map(|(name_space, digests)| {
                let digests = digests
                    .iter()
                    .map(|(id, digest)| ((*id).into(), digest.clone().into()))
                    .collect();
                (name_space.as_str().into(), Value::Map(digests))
            })
            .collect();
        let mut device_key_info = vec![("deviceKey".into(), key_to_cose(&self.device_key)?)];
        if !self.key_authorizations.is_empty() {
            device_key_info.push((
                "keyAuthorizations".into(),
                self.key_authorizations.to_value(),
            ));
        }
        let mut entries = vec![
            ("version".into(), self.version.as_str().into()),
            (
                "digestAlgorithm".into(),
                self.digest_algorithm.as_str().into(),
            ),
            ("valueDigests".into(), Value::Map(digests)),
            ("deviceKeyInfo".into(), Value::Map(device_key_info)),
            ("docType".into(), self.doc_type.as_str().into()),
            ("validityInfo".into(), self.validity_info.to_value()),
        ];
        entries.extend(self.status.clone().map(|status| ("status".into(), status)));
        Ok(Value::encoded_cbor(Value::Map(entries).to_vec()).to_vec())
    }
}

fn value_digests(value: &Value) -> Option<BTreeMap<String, BTreeMap<u64, Vec<u8>>>> {
    value
        .as_map()?
        .iter()
        .map(|(name_space, digests)| {
            let digests = digests
                .as_map()?
                .iter()
                .map(|(id, digest)| Some((id.as_unsigned()?, digest.as_bytes()?.to_vec())))
                .collect::<Option<_>>()?;
            Some((name_space.as_text()?.to_owned(), digests))
        })
        .collect()
}
