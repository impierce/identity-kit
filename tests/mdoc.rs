//! mdocs (ISO/IEC 18013-5): the `DeviceResponse` of its Annex D, and mdocs issued, presented
//! and tampered with here.
#![cfg(feature = "mdoc")]

mod common;

use std::sync::{Arc, Mutex};

use identity_kit::jose::{
    AcceptedAlgorithms, CertifiedSigner, DefaultVerifier, JwsAlgorithm, VerificationError,
};
use identity_kit::mdoc::cbor::Value;
use identity_kit::mdoc::{
    DeviceAuth, DeviceNameSpaces, DeviceResponse, DigestAlgorithm, Document, IssuerSigned,
    KeyAuthorizations, MDL_DOC_TYPE, MDL_DOCUMENT_SIGNER, MdocBuilder, MdocError,
    MdocValidationError, MdocValidationOptions, MdocValidator, SessionTranscript, ValidityInfo,
};
use identity_kit::resolver::{KeyReference, X509Certificate, X509Resolver};
use identity_kit::status_list::StatusListRef;
use identity_kit::vc::Timestamp;
use identity_kit::vc::validation::{
    CredentialStatus, StatusCheck, StatusError, StatusPolicy, TimeOptions, ValidationError,
};
use serde_json::json;

use common::certificates::{Ca, ROOT, es256_spki, name, sequence, tlv};
use common::{Ed25519Signer, Es256Signer};

const NAME_SPACE: &str = "org.iso.18013.5.1";
const OTHER_NAME_SPACE: &str = "org.iso.18013.5.1.aamva";

fn time(text: &str) -> Timestamp {
    text.parse().unwrap()
}

fn now() -> Timestamp {
    time("2026-06-01T12:00:00Z")
}

fn options() -> MdocValidationOptions {
    MdocValidationOptions::new().with_time(TimeOptions::at(now()))
}

/// The `extKeyUsage` extension with `id-mdl-kp-mdlDS`, 1.0.18013.5.1.2, critical.
fn mdl_document_signer() -> Vec<u8> {
    sequence(&[
        &[0x06, 0x03, 0x55, 0x1d, 0x25],
        &[0x01, 0x01, 0xff],
        &tlv(
            0x04,
            &sequence(&[&tlv(0x06, &[0x28, 0x81, 0x8c, 0x5d, 0x05, 0x01, 0x02])]),
        ),
    ])
}

/// The RFC 7515 A.3 key, certified by [`ROOT`] as a document signer of driving licences.
fn document_signer() -> CertifiedSigner<Es256Signer> {
    let certificate = ROOT.issue(
        2,
        &name("Example DS"),
        &es256_spki(),
        &[mdl_document_signer()],
    );
    CertifiedSigner::new(Es256Signer::rfc7515_a3(), vec![certificate])
}

/// The device: the RFC 8037 key.
fn device() -> Ed25519Signer {
    Ed25519Signer::rfc8037()
}

fn validity() -> ValidityInfo {
    ValidityInfo::new(time("2026-05-01T00:00:00Z"), time("2026-08-01T00:00:00Z"))
}

fn builder() -> MdocBuilder {
    MdocBuilder::new(MDL_DOC_TYPE, device().public_jwk(), validity())
        .with_element(NAME_SPACE, "family_name", "Doe")
        .with_element(NAME_SPACE, "given_name", "Jane")
        .with_element(
            NAME_SPACE,
            "birth_date",
            Value::Tag(1004, Box::new("1990-01-31".into())),
        )
        .with_element(NAME_SPACE, "age_over_18", true)
        .with_element(NAME_SPACE, "portrait", vec![0xff_u8, 0xd8, 0xff])
        .with_element(OTHER_NAME_SPACE, "DHS_compliance", "F")
}

async fn issued() -> IssuerSigned {
    builder().sign(&document_signer()).await.unwrap()
}

fn validator() -> MdocValidator<X509Resolver> {
    MdocValidator::new(X509Resolver::new([ROOT.root()]).unwrap(), DefaultVerifier)
}

/// The transcript of an exchange; one `nonce` is one exchange.
fn transcript(nonce: &str) -> SessionTranscript {
    SessionTranscript::with_handover(Value::from(vec![Value::from(nonce)]))
}

async fn presented(mdoc: IssuerSigned, device_name_spaces: DeviceNameSpaces) -> Document {
    Document::sign(mdoc, device_name_spaces, &transcript("nonce"), &device())
        .await
        .unwrap()
}

/// `document` as the verifier reads it, after `edit` changed its CBOR.
fn edited(document: Document, edit: impl FnOnce(&mut Value)) -> Result<Document, MdocError> {
    let mut value = Value::from_slice(&DeviceResponse::new(vec![document]).to_cbor()).unwrap();
    let Value::Array(documents) = member(&mut value, "documents") else {
        panic!("documents");
    };
    edit(&mut documents[0]);
    DeviceResponse::from_cbor(&value.to_vec()).map(|response| response.documents()[0].clone())
}

/// `mdoc` as read after `edit` changed its CBOR.
fn edited_mdoc(
    mdoc: &IssuerSigned,
    edit: impl FnOnce(&mut Value),
) -> Result<IssuerSigned, MdocError> {
    let mut value = Value::from_slice(&mdoc.to_cbor()).unwrap();
    edit(&mut value);
    IssuerSigned::from_cbor(&value.to_vec())
}

fn member<'a>(value: &'a mut Value, name: &str) -> &'a mut Value {
    let Value::Map(entries) = value else {
        panic!("no map has {name}");
    };
    let entry = entries
        .iter_mut()
        .find(|(key, _)| key.as_text() == Some(name));
    &mut entry.unwrap().1
}

fn element(value: &mut Value, index: usize) -> &mut Value {
    let Value::Array(elements) = value else {
        panic!("no array");
    };
    &mut elements[index]
}

/// Changes the data item embedded in `value`, tag 24.
fn edit_embedded(value: &mut Value, edit: impl FnOnce(&mut Value)) {
    let mut inner = Value::from_slice(value.as_encoded_cbor().unwrap()).unwrap();
    edit(&mut inner);
    *value = Value::encoded_cbor(inner.to_vec());
}

/// ISO/IEC 18013-5 Annex D.
mod annex_d {
    use super::*;

    const DEVICE_RESPONSE: &str = include_str!("vectors/mdoc/device_response.hex");

    fn response() -> Vec<u8> {
        let hex = DEVICE_RESPONSE.trim();
        (0..hex.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
            .collect()
    }

    fn document() -> Document {
        let response = DeviceResponse::from_cbor(&response()).unwrap();
        assert_eq!(response.status(), 0);
        response.documents()[0].clone()
    }

    /// The certificate of the example is trusted itself: its CA certificate is not part of it.
    fn validator(document: &Document) -> MdocValidator<X509Resolver> {
        let chain = document.issuer_signed().issuer_auth().x5chain().unwrap();
        let resolver = X509Resolver::new(Vec::<Vec<u8>>::new())
            .unwrap()
            .with_pinned(chain)
            .unwrap();
        MdocValidator::new(resolver, DefaultVerifier)
    }

    fn at(now: &str) -> MdocValidationOptions {
        MdocValidationOptions::new().with_time(TimeOptions::at(time(now)))
    }

    #[test]
    fn is_read_and_written_byte_for_byte() {
        let response = response();
        let read = DeviceResponse::from_cbor(&response).unwrap();
        assert_eq!(read.to_cbor(), response);
        assert_eq!(
            DeviceResponse::from_base64url(&read.to_base64url()).unwrap(),
            read
        );
    }

    #[test]
    fn has_the_elements_and_the_security_object_of_the_example() {
        let document = document();
        assert_eq!(document.doc_type(), MDL_DOC_TYPE);
        let mut json = document.issuer_signed().to_json().unwrap();
        let elements = json[NAME_SPACE].as_object_mut().unwrap();
        // A JPEG image.
        let portrait = elements.remove("portrait").unwrap();
        assert!(portrait.as_str().unwrap().starts_with("_9j_"));
        assert_eq!(
            serde_json::Value::Object(json),
            json!({
                NAME_SPACE: {
                    "family_name": "Doe",
                    "issue_date": "2019-10-20",
                    "expiry_date": "2024-10-20",
                    "document_number": "123456789",
                    "driving_privileges": [
                        {
                            "vehicle_category_code": "A",
                            "issue_date": "2018-08-09",
                            "expiry_date": "2024-10-20",
                        },
                        {
                            "vehicle_category_code": "B",
                            "issue_date": "2017-02-23",
                            "expiry_date": "2024-10-20",
                        },
                    ],
                },
            })
        );
        let mso = document.issuer_signed().mso();
        assert_eq!(mso.doc_type, MDL_DOC_TYPE);
        assert_eq!(mso.digest_algorithm, DigestAlgorithm::Sha256);
        assert_eq!(mso.value_digests[NAME_SPACE].len(), 13);
        assert_eq!(mso.validity_info.signed, time("2020-10-01T13:30:02Z"));
        assert_eq!(mso.validity_info.valid_until, time("2021-10-01T13:30:02Z"));
        assert_eq!(mso.device_key.crv(), Some("P-256"));
        let chain = document.issuer_signed().issuer_auth().x5chain().unwrap();
        let certificate = X509Certificate::from_der(&chain[0]).unwrap();
        assert_eq!(
            certificate.extended_key_usage().unwrap(),
            [MDL_DOCUMENT_SIGNER]
        );
    }

    #[tokio::test]
    async fn the_issuer_signature_and_the_digests_validate() {
        let document = document();
        let validator = validator(&document);
        let mdoc = document.issuer_signed();
        let options = at("2021-01-01T00:00:00Z").with_doc_type(MDL_DOC_TYPE);
        let validated = validator.validate(mdoc, &options).await.unwrap();
        assert_eq!(&validated.issuer_signed, mdoc);

        // Before it was signed, and after it expired. The certificate runs out first.
        for outside in ["2020-10-01T13:00:00Z", "2021-10-01T14:00:00Z"] {
            assert!(validator.validate(mdoc, &at(outside)).await.is_err());
        }
        // Without its certificate being trusted.
        let error = super::validator()
            .validate(mdoc, &options)
            .await
            .unwrap_err();
        assert!(matches!(error, MdocValidationError::KeyResolution(_)));
    }

    #[tokio::test]
    async fn the_device_mac_is_refused_not_ignored() {
        let document = document();
        assert!(matches!(document.device_auth(), DeviceAuth::Mac(_)));
        let error = validator(&document)
            .validate_presentation(&document, &transcript("nonce"), &at("2021-01-01T00:00:00Z"))
            .await
            .unwrap_err();
        assert!(matches!(error, MdocValidationError::DeviceMac));
    }
}

#[tokio::test]
async fn an_mdoc_is_issued_presented_and_validated() {
    let mdoc = issued().await;
    // The holder reads what the issuer hands out, and checks it.
    let received = IssuerSigned::from_base64url(&mdoc.to_base64url()).unwrap();
    assert_eq!(received, mdoc);
    validator().validate(&received, &options()).await.unwrap();

    // The holder discloses two elements.
    let selected = received.select(|name_space, element| {
        name_space == NAME_SPACE && ["family_name", "birth_date"].contains(&element)
    });
    let document = presented(selected, DeviceNameSpaces::new()).await;
    let response = DeviceResponse::new(vec![document]).to_base64url();

    // The verifier reads them.
    let response = DeviceResponse::from_base64url(&response).unwrap();
    let [document] = response.documents() else {
        panic!("one document");
    };
    let presentation = validator()
        .validate_presentation(
            document,
            &transcript("nonce"),
            &options().with_doc_type(MDL_DOC_TYPE),
        )
        .await
        .unwrap();
    assert_eq!(
        serde_json::Value::Object(presentation.mdoc.issuer_signed.to_json().unwrap()),
        json!({ NAME_SPACE: { "family_name": "Doe", "birth_date": "1990-01-31" } })
    );
    assert_eq!(
        presentation
            .mdoc
            .issuer_signed
            .element(NAME_SPACE, "family_name"),
        Some(&"Doe".into())
    );
    assert_eq!(
        presentation
            .mdoc
            .issuer_signed
            .element(NAME_SPACE, "portrait"),
        None
    );
    assert!(presentation.device_name_spaces.name_spaces().is_empty());
    let KeyReference::X509Chain(chain) = presentation.mdoc.issuer_key else {
        panic!("a certificate chain");
    };
    assert_eq!(
        X509Certificate::from_der(&chain[0]).unwrap().subject(),
        "CN=Example DS"
    );
}

/// The device signs with P-256 and the issuer with EdDSA, digests are SHA-384 and SHA-512, and
/// the certificate is issued by an intermediate CA, so `x5chain` is an array.
#[tokio::test]
async fn other_algorithms_and_a_longer_chain() {
    const ISSUING_CA: Ca = Ca {
        seed: 7,
        name: "Example Issuing CA",
    };
    let signer = ISSUING_CA.eddsa_signer(3, "Example Issuer", &[ROOT.certify(2, &ISSUING_CA)]);
    for digest_algorithm in [DigestAlgorithm::Sha384, DigestAlgorithm::Sha512] {
        let device = Es256Signer::rfc7515_a3();
        let mdoc = MdocBuilder::new("com.example.pass", device.public_jwk(), validity())
            .with_element("com.example", "level", 3_u64)
            .with_digest_algorithm(digest_algorithm)
            .sign(&signer)
            .await
            .unwrap();
        assert_eq!(mdoc.issuer_auth().algorithm(), JwsAlgorithm::EdDSA);
        assert_eq!(mdoc.issuer_auth().x5chain().unwrap().len(), 2);
        let document = Document::sign(mdoc, DeviceNameSpaces::new(), &transcript("n"), &device)
            .await
            .unwrap();
        let document = edited(document, |_| {}).unwrap();
        validator()
            .validate_presentation(&document, &transcript("n"), &options())
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn a_presentation_is_bound_to_its_exchange_and_its_device() {
    let document = presented(issued().await, DeviceNameSpaces::new()).await;
    let error = validator()
        .validate_presentation(&document, &transcript("other"), &options())
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        MdocValidationError::DeviceSignature(VerificationError::InvalidSignature)
    ));

    // Someone who got hold of the mdoc, without the device key.
    let mut thief = device();
    thief.key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
    let stolen = Document::sign(
        issued().await,
        DeviceNameSpaces::new(),
        &transcript("nonce"),
        &thief,
    )
    .await
    .unwrap();
    let error = validator()
        .validate_presentation(&stolen, &transcript("nonce"), &options())
        .await
        .unwrap_err();
    assert!(matches!(error, MdocValidationError::DeviceSignature(_)));

    // A payload in the signature, where a verifier could take it for what was signed.
    let attached = edited(document, |document| {
        let auth = member(member(document, "deviceSigned"), "deviceAuth");
        *element(member(auth, "deviceSignature"), 2) = Value::Bytes(vec![1]);
    })
    .unwrap();
    let error = validator()
        .validate_presentation(&attached, &transcript("nonce"), &options())
        .await
        .unwrap_err();
    assert!(matches!(error, MdocValidationError::AttachedPayload));
}

#[tokio::test]
async fn the_document_type_is_the_signed_and_the_expected_one() {
    let document = presented(issued().await, DeviceNameSpaces::new()).await;
    let error = validator()
        .validate_presentation(
            &document,
            &transcript("nonce"),
            &options().with_doc_type("eu.europa.ec.eudi.pid.1"),
        )
        .await
        .unwrap_err();
    assert!(matches!(error, MdocValidationError::DocType { .. }));

    let renamed = edited(document, |document| {
        *member(document, "docType") = "eu.europa.ec.eudi.pid.1".into();
    })
    .unwrap();
    let error = validator()
        .validate_presentation(&renamed, &transcript("nonce"), &options())
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        MdocValidationError::DocType { expected, .. } if expected == MDL_DOC_TYPE
    ));
}

#[tokio::test]
async fn a_changed_element_is_refused() {
    fn items(value: &mut Value) -> &mut Value {
        member(member(value, "nameSpaces"), NAME_SPACE)
    }
    let mdoc = issued().await;
    let changed_value = edited_mdoc(&mdoc, |value| {
        edit_embedded(element(items(value), 0), |item| {
            *member(item, "elementValue") = "Smith".into();
        });
    });
    let changed_name = edited_mdoc(&mdoc, |value| {
        edit_embedded(element(items(value), 0), |item| {
            *member(item, "elementIdentifier") = "birth_place".into();
        });
    });
    let unknown_digest = edited_mdoc(&mdoc, |value| {
        edit_embedded(element(items(value), 0), |item| {
            *member(item, "digestID") = 99_u64.into();
        });
    });
    let other_name_space = edited_mdoc(&mdoc, |value| {
        let Value::Map(entries) = member(value, "nameSpaces") else {
            panic!("name spaces");
        };
        entries[0].0 = "com.example".into();
    });
    for changed in [
        changed_value,
        changed_name,
        unknown_digest,
        other_name_space,
    ] {
        let error = validator()
            .validate(&changed.unwrap(), &options())
            .await
            .unwrap_err();
        assert!(
            matches!(error, MdocValidationError::Digest { .. }),
            "{error}"
        );
    }
}

#[tokio::test]
async fn a_changed_security_object_or_signature_is_refused() {
    let mdoc = issued().await;
    let later = edited_mdoc(&mdoc, |value| {
        let payload = element(member(value, "issuerAuth"), 2);
        let mut mso = Value::from_slice(payload.as_bytes().unwrap()).unwrap();
        edit_embedded(&mut mso, |mso| {
            *member(member(mso, "validityInfo"), "validUntil") =
                Value::Tag(0, Box::new("2036-08-01T00:00:00Z".into()));
        });
        *payload = Value::Bytes(mso.to_vec());
    });
    let signature = edited_mdoc(&mdoc, |value| {
        *element(member(value, "issuerAuth"), 3) = Value::Bytes(vec![1; 64]);
    });
    for changed in [later, signature] {
        let error = validator()
            .validate(&changed.unwrap(), &options())
            .await
            .unwrap_err();
        assert!(
            matches!(error, MdocValidationError::IssuerSignature(_)),
            "{error}"
        );
    }
}

/// ISO/IEC 18013-5 Annex B reserves a key purpose for document signers, so that a certificate
/// the same CA issued for something else issues no driving licence.
#[tokio::test]
async fn the_certificate_must_be_for_the_document_type() {
    let other_purpose = ROOT.es256_signer(3, "Example Web Server", &[]);
    let mdl = builder().sign(&other_purpose).await.unwrap();
    let error = validator().validate(&mdl, &options()).await.unwrap_err();
    assert!(matches!(
        error,
        MdocValidationError::ExtendedKeyUsage(oid) if oid == MDL_DOCUMENT_SIGNER
    ));

    let other_type = MdocBuilder::new("com.example.pass", device().public_jwk(), validity())
        .with_element("com.example", "level", 3_u64)
        .sign(&other_purpose)
        .await
        .unwrap();
    validator().validate(&other_type, &options()).await.unwrap();
    let error = validator()
        .validate(&other_type, &options().with_extended_key_usage("1.2.3"))
        .await
        .unwrap_err();
    assert!(matches!(error, MdocValidationError::ExtendedKeyUsage(_)));
}

#[tokio::test]
async fn the_certificate_chain_is_there_and_trusted() {
    let mdoc = issued().await;
    let without = edited_mdoc(&mdoc, |value| {
        *element(member(value, "issuerAuth"), 1) = Value::Map(vec![]);
    })
    .unwrap();
    let error = validator()
        .validate(&without, &options())
        .await
        .unwrap_err();
    assert!(matches!(error, MdocValidationError::NoCertificateChain));

    let other = Ca {
        seed: 8,
        name: "Other Root",
    };
    let untrusting =
        MdocValidator::new(X509Resolver::new([other.root()]).unwrap(), DefaultVerifier);
    let error = untrusting.validate(&mdoc, &options()).await.unwrap_err();
    assert!(matches!(error, MdocValidationError::KeyResolution(_)));

    // Nor does an issuer sign without one.
    let error = builder()
        .sign(&Es256Signer::rfc7515_a3())
        .await
        .unwrap_err();
    assert!(matches!(error, MdocError::NoCertificateChain));
}

#[tokio::test]
async fn the_algorithms_are_those_accepted() {
    let document = presented(issued().await, DeviceNameSpaces::new()).await;
    let accepted = options()
        .with_accepted_algorithms([JwsAlgorithm::ES256])
        .with_accepted_device_algorithms([JwsAlgorithm::EdDSA]);
    let validate = async |options: MdocValidationOptions| {
        validator()
            .validate_presentation(&document, &transcript("nonce"), &options)
            .await
    };
    validate(accepted.clone()).await.unwrap();
    let issuer = accepted
        .clone()
        .with_accepted_algorithms([JwsAlgorithm::EdDSA]);
    assert!(matches!(
        validate(issuer).await.unwrap_err(),
        MdocValidationError::DisallowedAlgorithm(JwsAlgorithm::ES256)
    ));
    let device = accepted.with_accepted_device_algorithms(AcceptedAlgorithms::only([]));
    assert!(matches!(
        validate(device).await.unwrap_err(),
        MdocValidationError::DisallowedDeviceAlgorithm(JwsAlgorithm::EdDSA)
    ));
}

#[tokio::test]
async fn the_validity_period_is_checked() {
    let mdoc = issued().await;
    let at = |now: &str| MdocValidationOptions::new().with_time(TimeOptions::at(time(now)));
    let error = validator()
        .validate(&mdoc, &at("2026-04-30T23:59:59Z"))
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        MdocValidationError::Validation(ValidationError::NotYetValid { .. })
    ));
    let error = validator()
        .validate(&mdoc, &at("2026-08-01T00:00:00Z"))
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        MdocValidationError::Validation(ValidationError::Expired { .. })
    ));

    // The certificate is valid from 2020 on.
    let backdated = ValidityInfo::new(time("2019-01-01T00:00:00Z"), time("2027-01-01T00:00:00Z"));
    let mdoc = MdocBuilder::new(MDL_DOC_TYPE, device().public_jwk(), backdated)
        .with_element(NAME_SPACE, "family_name", "Doe")
        .sign(&document_signer())
        .await
        .unwrap();
    let error = validator().validate(&mdoc, &options()).await.unwrap_err();
    assert!(matches!(
        error,
        MdocValidationError::SignedOutsideCertificateValidity(_)
    ));
}

#[tokio::test]
async fn times_are_whole_seconds() {
    let validity = ValidityInfo::new(
        time("2026-05-01T00:00:00.75Z"),
        time("2026-08-01T00:00:00.5Z"),
    )
    .with_valid_from(time("2026-05-02T00:00:00.1Z"))
    .with_expected_update(time("2026-07-01T00:00:00.1Z"));
    let mdoc = MdocBuilder::new(MDL_DOC_TYPE, device().public_jwk(), validity)
        .with_element(NAME_SPACE, "family_name", "Doe")
        .sign(&document_signer())
        .await
        .unwrap();
    let read = mdoc.mso().validity_info;
    assert_eq!(read, validity);
    assert_eq!(read.signed, time("2026-05-01T00:00:00Z"));
    assert_eq!(read.expected_update, Some(time("2026-07-01T00:00:00Z")));
}

#[tokio::test]
async fn the_device_signs_only_what_it_is_authorized_for() {
    let authorizations = KeyAuthorizations::new()
        .with_name_space("com.example.device")
        .with_element(NAME_SPACE, "location");
    let mdoc = builder()
        .with_key_authorizations(authorizations)
        .sign(&document_signer())
        .await
        .unwrap();
    let authorized = DeviceNameSpaces::new()
        .with_element("com.example.device", "anything", 1_u64)
        .with_element(NAME_SPACE, "location", "here");
    let validate = async |device_name_spaces: DeviceNameSpaces| {
        let document = presented(mdoc.clone(), device_name_spaces).await;
        let document = edited(document, |_| {}).unwrap();
        validator()
            .validate_presentation(&document, &transcript("nonce"), &options())
            .await
    };
    let presentation = validate(authorized.clone()).await.unwrap();
    assert_eq!(presentation.device_name_spaces, authorized);
    for (name_space, element) in [(NAME_SPACE, "age_over_21"), ("com.example", "location")] {
        let error = validate(authorized.clone().with_element(name_space, element, true))
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            MdocValidationError::UnauthorizedElement { .. }
        ));
    }
}

/// Records the status it is asked about and answers with a fixed result.
#[derive(Clone)]
struct RecordingCheck {
    asked: Arc<Mutex<Vec<StatusListRef>>>,
    revoked: bool,
}

#[async_trait::async_trait]
impl StatusCheck for RecordingCheck {
    async fn check(&self, status: CredentialStatus<'_>, _: TimeOptions) -> Result<(), StatusError> {
        let CredentialStatus::StatusClaim(status) = status else {
            return Err(StatusError::Unsupported(status.mechanism()));
        };
        let Some(reference) = &status.status_list else {
            return Err(StatusError::Unsupported("other".to_owned()));
        };
        self.asked.lock().unwrap().push(reference.clone());
        if self.revoked {
            Err(StatusError::Invalid("revoked".to_owned()))
        } else {
            Ok(())
        }
    }
}

#[tokio::test]
async fn the_status_is_checked_or_refused() {
    let reference = StatusListRef::new("https://example.com/statuslists/1", 412);
    let mdoc = builder()
        .with_status(&reference)
        .sign(&document_signer())
        .await
        .unwrap();

    // Without a check for it, by the policy.
    let error = validator().validate(&mdoc, &options()).await.unwrap_err();
    assert!(matches!(
        error,
        MdocValidationError::Validation(ValidationError::StatusUnchecked(_))
    ));
    for policy in [StatusPolicy::SkipUnsupported, StatusPolicy::SkipAll] {
        validator()
            .validate(&mdoc, &options().with_status(policy))
            .await
            .unwrap();
    }

    for revoked in [false, true] {
        let check = RecordingCheck {
            asked: Arc::default(),
            revoked,
        };
        let result = validator()
            .with_status_check(check.clone())
            .validate(&mdoc, &options())
            .await;
        assert_eq!(result.is_err(), revoked);
        assert_eq!(
            *check.asked.lock().unwrap(),
            std::slice::from_ref(&reference)
        );
    }
}

#[tokio::test]
async fn an_element_given_twice_is_refused() {
    let error = builder()
        .with_element(NAME_SPACE, "family_name", "Smith")
        .sign(&document_signer())
        .await
        .unwrap_err();
    assert!(matches!(error, MdocError::DuplicateElement { .. }));

    let error = edited_mdoc(&issued().await, |value| {
        let Value::Array(items) = member(member(value, "nameSpaces"), NAME_SPACE) else {
            panic!("items");
        };
        items.push(items[0].clone());
    })
    .unwrap_err();
    assert!(matches!(error, MdocError::DuplicateElement { .. }));
}

#[tokio::test]
async fn cose_headers_that_mislead_are_refused() {
    let mdoc = issued().await;
    let with_headers = |protected: Value, unprotected: Vec<(Value, Value)>| {
        edited_mdoc(&mdoc, |value| {
            let issuer_auth = member(value, "issuerAuth");
            *element(issuer_auth, 0) = Value::Bytes(protected.to_vec());
            *element(issuer_auth, 1) = Value::Map(unprotected);
        })
    };
    let entry = |label: i64, value: Value| (Value::from(label), value);
    let alg = entry(1, Value::from(-7_i64));
    for (protected, unprotected) in [
        // `alg` that nobody signed, alone or next to the signed one.
        (vec![], vec![alg.clone()]),
        (vec![alg.clone()], vec![alg.clone()]),
        // `crit`.
        (
            vec![alg.clone(), entry(2, Value::Array(vec![1_u64.into()]))],
            vec![],
        ),
    ] {
        let error = with_headers(Value::Map(protected), unprotected).unwrap_err();
        assert!(matches!(error, MdocError::Header(_)), "{error}");
    }
    // HMAC 256/256.
    let error = with_headers(Value::Map(vec![entry(1, 5_u64.into())]), vec![]).unwrap_err();
    assert!(matches!(
        error,
        MdocError::UnsupportedCoseAlgorithm(algorithm) if algorithm == "5"
    ));
    // ESP256 (RFC 9864), which HAIP allows next to ES256, is the same algorithm.
    let esp256 = with_headers(Value::Map(vec![entry(1, Value::from(-9_i64))]), vec![]).unwrap();
    assert_eq!(esp256.issuer_auth().algorithm(), JwsAlgorithm::ES256);
}

#[tokio::test]
async fn structures_that_are_not_an_mdoc_are_refused() {
    let mdoc = issued().await;
    assert!(matches!(
        IssuerSigned::from_base64url("a+b"),
        Err(MdocError::Base64(_))
    ));
    let mso = |edit: fn(&mut Value)| {
        edited_mdoc(&mdoc, |value| {
            let payload = element(member(value, "issuerAuth"), 2);
            let mut mso = Value::from_slice(payload.as_bytes().unwrap()).unwrap();
            edit_embedded(&mut mso, edit);
            *payload = Value::Bytes(mso.to_vec());
        })
    };
    assert!(matches!(
        mso(|mso| *member(mso, "version") = "2.0".into()),
        Err(MdocError::UnsupportedVersion { .. })
    ));
    assert!(matches!(
        mso(|mso| *member(mso, "digestAlgorithm") = "SHA-1".into()),
        Err(MdocError::UnsupportedDigestAlgorithm(_))
    ));
    // A date without its tag.
    assert!(matches!(
        mso(|mso| {
            *member(member(mso, "validityInfo"), "signed") = "2026-05-01T00:00:00Z".into();
        }),
        Err(MdocError::Member {
            structure: "ValidityInfo",
            member: "signed"
        })
    ));
    let device_key = |edit: fn(&mut Vec<(Value, Value)>)| {
        edited_mdoc(&mdoc, |value| {
            let payload = element(member(value, "issuerAuth"), 2);
            let mut mso = Value::from_slice(payload.as_bytes().unwrap()).unwrap();
            edit_embedded(&mut mso, |mso| {
                let Value::Map(key) = member(member(mso, "deviceKeyInfo"), "deviceKey") else {
                    panic!("a key");
                };
                edit(key);
            });
            *payload = Value::Bytes(mso.to_vec());
        })
    };
    assert!(device_key(|_| {}).is_ok());
    // A private key, a key for something else and a key of another curve.
    for edit in [
        (|key| key.push((Value::from(-4_i64), vec![1_u8; 32].into()))) as fn(&mut Vec<_>),
        |key| key.push((4_u64.into(), Value::Array(vec![7_u64.into()]))),
        |key| key[1].1 = 4_u64.into(),
    ] {
        assert!(matches!(device_key(edit), Err(MdocError::DeviceKey(_))));
    }

    let mut value = Value::from_slice(&DeviceResponse::new(vec![]).to_cbor()).unwrap();
    assert!(DeviceResponse::from_cbor(&value.to_vec()).is_ok());
    *member(&mut value, "version") = "2.0".into();
    assert!(matches!(
        DeviceResponse::from_cbor(&value.to_vec()),
        Err(MdocError::UnsupportedVersion { .. })
    ));
}

/// The random value of an item lets whoever sees it confirm a guess of the element.
#[tokio::test]
async fn debug_output_leaves_out_the_salts() {
    let mdoc = issued().await;
    let debug = format!("{:?}", mdoc.name_spaces());
    assert!(debug.contains("family_name"));
    assert!(!debug.contains("random"));
}
