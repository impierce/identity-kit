//! Issuing an mdoc.

use std::collections::BTreeMap;

use indexmap::IndexMap;

use super::cbor::Value;
use super::cose::CoseSign1;
use super::error::MdocError;
use super::issuer_signed::{IssuerSigned, IssuerSignedItem, check_unique};
use super::mso::{DigestAlgorithm, KeyAuthorizations, MobileSecurityObject, ValidityInfo};
use crate::jose::{Jwk, Signer};

/// The version of the Mobile Security Objects written.
const VERSION: &str = "1.0";

/// The bytes of the random value each digest is salted with; ISO/IEC 18013-5 §9.1.2.5 asks for
/// at least 16.
const RANDOM_BYTES: usize = 32;

/// Issues an mdoc: elements by namespace under a document type, bound to a device key.
///
/// The elements are taken as they are. Whether a document type has them, and with which CBOR
/// type (a `full-date` is [`Value::Tag`] 1004 around text, say), is for the issuer to know.
///
/// # Examples
///
/// ```no_run
/// use core::time::Duration;
/// use identity_kit::jose::{Jwk, Signer};
/// use identity_kit::mdoc::{IssuerSigned, MdocBuilder, MdocError, ValidityInfo};
/// use identity_kit::vc::Timestamp;
///
/// # async fn issue(
/// #     document_signer: impl Signer,
/// #     device_key: Jwk,
/// # ) -> Result<IssuerSigned, MdocError> {
/// const NAME_SPACE: &str = "org.iso.18013.5.1";
///
/// let now = Timestamp::now();
/// let validity = ValidityInfo::new(now, now.saturating_add(Duration::from_secs(14 * 86_400)));
/// // `document_signer` is a `CertifiedSigner`: the certificate chain goes into the mdoc.
/// let mdoc = MdocBuilder::new("org.iso.18013.5.1.mDL", device_key, validity)
///     .with_element(NAME_SPACE, "family_name", "Doe")
///     .with_element(NAME_SPACE, "age_over_18", true)
///     .sign(&document_signer)
///     .await?;
/// # Ok(mdoc)
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct MdocBuilder {
    doc_type: String,
    device_key: Jwk,
    validity_info: ValidityInfo,
    name_spaces: IndexMap<String, Vec<(String, Value)>>,
    digest_algorithm: DigestAlgorithm,
    key_authorizations: KeyAuthorizations,
    status: Option<Value>,
}

impl MdocBuilder {
    /// An mdoc of type `doc_type` for the device that holds `device_key`, a P-256 or Ed25519
    /// key, valid as `validity_info` says.
    pub fn new(doc_type: impl Into<String>, device_key: Jwk, validity_info: ValidityInfo) -> Self {
        Self {
            doc_type: doc_type.into(),
            device_key,
            validity_info,
            name_spaces: IndexMap::new(),
            digest_algorithm: DigestAlgorithm::default(),
            key_authorizations: KeyAuthorizations::default(),
            status: None,
        }
    }

    /// This mdoc with `element` in `name_space`.
    #[must_use]
    pub fn with_element(
        mut self,
        name_space: impl Into<String>,
        element: impl Into<String>,
        value: impl Into<Value>,
    ) -> Self {
        self.name_spaces
            .entry(name_space.into())
            .or_default()
            .push((element.into(), value.into()));
        self
    }

    /// This mdoc with digests in `digest_algorithm`; SHA-256 by default.
    #[must_use]
    pub fn with_digest_algorithm(mut self, digest_algorithm: DigestAlgorithm) -> Self {
        self.digest_algorithm = digest_algorithm;
        self
    }

    /// This mdoc letting the device key sign the elements `key_authorizations` lists; none by
    /// default.
    #[must_use]
    pub fn with_key_authorizations(mut self, key_authorizations: KeyAuthorizations) -> Self {
        self.key_authorizations = key_authorizations;
        self
    }

    /// This mdoc with the entry `idx` of the Token Status List at `uri` as its status (Token
    /// Status List §6.3).
    #[must_use]
    pub fn with_status(mut self, reference: &crate::status_list::StatusListRef) -> Self {
        let status_list = Value::Map(vec![
            ("idx".into(), reference.idx.into()),
            ("uri".into(), reference.uri.as_str().into()),
        ]);
        self.status = Some(Value::Map(vec![("status_list".into(), status_list)]));
        self
    }

    /// Signs the mdoc with `signer`, the document signer: its key and the chain of its
    /// certificate ([`CertifiedSigner`](crate::jose::CertifiedSigner)), without the trust
    /// anchor.
    ///
    /// The digest ids of a namespace are assigned in random order, so that they do not tell
    /// which elements were left out of a presentation.
    ///
    /// # Errors
    ///
    /// [`MdocError::NoCertificateChain`] for a signer without one, [`MdocError::NoElements`]
    /// for an mdoc without elements, [`MdocError::DuplicateElement`] for an element given
    /// twice, [`MdocError::DeviceKey`] for a device key of another type,
    /// [`MdocError::UnsupportedSigningAlgorithm`] and [`MdocError::Sign`] for the signer, and
    /// [`MdocError::Randomness`].
    pub async fn sign(self, signer: &(impl Signer + ?Sized)) -> Result<IssuerSigned, MdocError> {
        let chain = signer
            .x5c()
            .filter(|chain| !chain.is_empty())
            .ok_or(MdocError::NoCertificateChain)?;
        if self.name_spaces.is_empty() {
            return Err(MdocError::NoElements);
        }
        let mut name_spaces = IndexMap::new();
        let mut value_digests = BTreeMap::new();
        for (name_space, elements) in self.name_spaces {
            check_unique(&name_space, elements.iter().map(|(name, _)| name.as_str()))?;
            let ids = shuffled(elements.len())?;
            let mut items = Vec::with_capacity(elements.len());
            let mut digests = BTreeMap::new();
            for (id, (element, value)) in ids.into_iter().zip(elements) {
                let random = random::<RANDOM_BYTES>()?.to_vec();
                let item = IssuerSignedItem::new(id, random, element, value);
                digests.insert(id, self.digest_algorithm.digest(&item.to_value().to_vec()));
                items.push(item);
            }
            value_digests.insert(name_space.clone(), digests);
            name_spaces.insert(name_space, items);
        }
        let mso = MobileSecurityObject {
            version: VERSION.to_owned(),
            digest_algorithm: self.digest_algorithm,
            value_digests,
            device_key: self.device_key.public(),
            key_authorizations: self.key_authorizations,
            doc_type: self.doc_type,
            validity_info: self.validity_info,
            status: self.status,
        };
        let payload = mso.to_payload()?;
        // What a reader makes of it, so that an issued mdoc equals the same mdoc read back.
        let mso = MobileSecurityObject::from_payload(&payload)?;
        let issuer_auth = CoseSign1::sign(payload, false, Some(chain), signer).await?;
        Ok(IssuerSigned::new(name_spaces, issuer_auth, mso))
    }
}

fn random<const N: usize>() -> Result<[u8; N], MdocError> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|e| MdocError::Randomness(Box::new(e)))?;
    Ok(bytes)
}

/// The numbers below `count` in random order (Fisher-Yates).
fn shuffled(count: usize) -> Result<Vec<u64>, MdocError> {
    let mut numbers: Vec<u64> = (0..count as u64).collect();
    for last in (1..count).rev() {
        // The bias of the remainder of 64 random bits is negligible for any number of elements.
        let other = u64::from_be_bytes(random()?) % (last as u64 + 1);
        let other = usize::try_from(other).unwrap_or(last);
        numbers.swap(last, other);
    }
    Ok(numbers)
}

#[cfg(test)]
mod tests {
    use super::shuffled;

    #[test]
    fn digest_ids_are_a_permutation() {
        for count in [0, 1, 2, 50] {
            let mut ids = shuffled(count).unwrap();
            ids.sort_unstable();
            assert_eq!(ids, (0..count as u64).collect::<Vec<_>>());
        }
        let in_order: Vec<u64> = (0..50).collect();
        assert_ne!(shuffled(50).unwrap(), in_order);
    }
}
