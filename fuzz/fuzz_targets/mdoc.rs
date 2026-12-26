//! mdoc parsing (ISO/IEC 18013-5, RFC 8949): arbitrary CBOR never panics, and whatever parses
//! is written back to bytes that parse to the same structure. Values are compared by their
//! encoding, as a NaN does not equal itself.
#![no_main]

use identity_kit::mdoc::cbor::Value;
use identity_kit::mdoc::{DeviceResponse, IssuerSigned, SessionTranscript};
use libfuzzer_sys::fuzz_target;

fn exercise(mdoc: &IssuerSigned) {
    let _ = mdoc.to_json();
    let _ = mdoc.issuer_auth().x5chain();
    assert_eq!(mdoc.select(|_, _| true).to_cbor(), mdoc.to_cbor());
    let none = mdoc.select(|_, _| false);
    assert!(none.name_spaces().is_empty());
    let none = IssuerSigned::from_cbor(&none.to_cbor()).expect("an mdoc without elements parses");
    assert_eq!(none.issuer_auth(), mdoc.issuer_auth());
}

fuzz_target!(|data: &[u8]| {
    if let Ok(value) = Value::from_slice(data) {
        let encoded = value.to_vec();
        let read = Value::from_slice(&encoded).expect("an encoded value decodes");
        assert_eq!(read.to_vec(), encoded);
        let _ = value.to_json();
    }
    if let Ok(mdoc) = IssuerSigned::from_cbor(data) {
        let encoded = mdoc.to_cbor();
        let read = IssuerSigned::from_cbor(&encoded).expect("an encoded mdoc parses");
        assert_eq!(read.to_cbor(), encoded);
        assert_eq!(mdoc.to_base64url(), read.to_base64url());
        exercise(&mdoc);
    }
    if let Ok(response) = DeviceResponse::from_cbor(data) {
        let encoded = response.to_cbor();
        let read = DeviceResponse::from_cbor(&encoded).expect("an encoded response parses");
        assert_eq!(read.to_cbor(), encoded);
        for document in response.documents() {
            exercise(document.issuer_signed());
        }
    }
    if let Ok(transcript) = SessionTranscript::from_cbor(data) {
        let encoded = transcript.to_cbor();
        assert!(SessionTranscript::from_cbor(&encoded).is_ok());
    }
});
