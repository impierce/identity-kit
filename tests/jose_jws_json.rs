//! The JWS JSON Serialization (RFC 7515 §7.2): the general example of RFC 7515 Appendix A.6
//! and the flattened one of Appendix A.7, verified with the keys of Appendix A.2 and A.3, and
//! what the parser refuses.

mod common;

use identity_kit::jose::{
    CompactJws, DefaultVerifier, JsonJws, Jwk, JwsAlgorithm, JwsError, JwsHeader,
    VerificationError, encode_compact, encode_json,
};
use serde_json::{Value, json};

use common::{Ed25519Signer, Es256Signer, encode};

/// RFC 7515 Appendix A.6.4.
const RFC7515_A6: &str = include_str!("vectors/jws_json/rfc7515_a6_general.json");
/// RFC 7515 Appendix A.7.
const RFC7515_A7: &str = include_str!("vectors/jws_json/rfc7515_a7_flattened.json");

/// RFC 7515 Appendix A.1, the payload of A.6 and A.7.
const RFC7515_PAYLOAD: &[u8] =
    b"{\"iss\":\"joe\",\r\n \"exp\":1300819380,\r\n \"http://example.com/is_root\":true}";

/// RFC 7515 Appendix A.2, the modulus of the RSA key of the first signature of A.6.
const RFC7515_A2_N: &str = "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ";

fn rfc7515_a2_key() -> Jwk {
    serde_json::from_value(json!({ "kty": "RSA", "n": RFC7515_A2_N, "e": "AQAB" })).unwrap()
}

/// The RFC 7515 Appendix A.3 key, of the second signature of A.6 and the signature of A.7.
fn rfc7515_a3_key() -> Jwk {
    Es256Signer::rfc7515_a3().public_jwk()
}

/// `jws` with the JSON object at `pointer` changed by `change`, serialized.
fn changed(jws: &str, pointer: &str, change: impl FnOnce(&mut Value)) -> String {
    let mut value: Value = serde_json::from_str(jws).unwrap();
    change(value.pointer_mut(pointer).unwrap());
    value.to_string()
}

/// A protected header: base64url of `header`.
fn protected(header: &str) -> String {
    encode(header.as_bytes())
}

/// A flattened JWS of `protected`, `header` if any, an empty payload and a placeholder
/// signature.
fn flattened(protected: &str, header: Option<&Value>) -> String {
    let mut jws = json!({ "payload": "", "protected": protected, "signature": "AA" });
    if let Some(header) = header {
        jws["header"] = header.clone();
    }
    jws.to_string()
}

// ---------------------------------------------------------------------------------------------
// Specification vectors
// ---------------------------------------------------------------------------------------------

#[test]
fn rfc7515_a6_general_serialization_parses_and_both_signatures_verify() {
    let jws = JsonJws::parse(RFC7515_A6).unwrap();

    assert!(!jws.is_flattened());
    assert_eq!(jws.payload(), RFC7515_PAYLOAD);
    let [rs256, es256] = jws.signatures() else {
        panic!("two signatures, found {}", jws.signatures().len())
    };

    // A.6.1 and A.6.2: the protected headers and the `kid`s of the unprotected ones.
    assert_eq!(rs256.protected(), "eyJhbGciOiJSUzI1NiJ9");
    assert_eq!(
        rs256.protected_header(),
        json!({"alg": "RS256"}).as_object().unwrap()
    );
    assert_eq!(
        rs256.unprotected_header(),
        json!({"kid": "2010-12-29"}).as_object().unwrap()
    );
    assert_eq!(es256.protected(), "eyJhbGciOiJFUzI1NiJ9");
    assert_eq!(
        es256.unprotected_header(),
        json!({"kid": "e9bc097a-ce51-4036-9562-d2ade882db0d"})
            .as_object()
            .unwrap()
    );
    // A.6.3: the JOSE Headers are the unions.
    let header = rs256.header().unwrap();
    assert_eq!(
        (header.alg, header.kid.as_deref()),
        (JwsAlgorithm::RS256, Some("2010-12-29"))
    );
    let header = es256.header().unwrap();
    assert_eq!(header.alg, JwsAlgorithm::ES256);
    assert_eq!(
        header.kid.as_deref(),
        Some("e9bc097a-ce51-4036-9562-d2ade882db0d")
    );
    assert_eq!(
        (rs256.alg_name(), rs256.alg()),
        ("RS256", Some(JwsAlgorithm::RS256))
    );
    assert_eq!(es256.kid(), Some("e9bc097a-ce51-4036-9562-d2ade882db0d"));

    // Each signature is the one of the compact JWS of Appendix A.2 and A.3.
    assert_eq!(rs256.signature().len(), 256);
    assert_eq!(es256.signature().len(), 64);
    assert_eq!(
        es256.signing_input(),
        b"eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ"
    );
    assert_eq!(
        es256.to_compact(),
        "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q"
    );
    let compact = es256.decode().unwrap();
    assert_eq!(compact.as_str(), es256.to_compact());
    assert_eq!(compact.verify(&DefaultVerifier, &rfc7515_a3_key()), Ok(()));
    // The key of one signature does not verify the other.
    assert!(compact.verify(&DefaultVerifier, &rfc7515_a2_key()).is_err());

    let result = rs256
        .decode()
        .unwrap()
        .verify(&DefaultVerifier, &rfc7515_a2_key());
    #[cfg(feature = "rsa")]
    assert_eq!(result, Ok(()));
    #[cfg(not(feature = "rsa"))]
    assert_eq!(
        result,
        Err(VerificationError::UnsupportedAlgorithm(JwsAlgorithm::RS256))
    );
}

#[test]
fn rfc7515_a7_flattened_serialization_parses_and_verifies() {
    let jws = JsonJws::parse(RFC7515_A7).unwrap();

    assert!(jws.is_flattened());
    assert_eq!(jws.payload(), RFC7515_PAYLOAD);
    let [signature] = jws.signatures() else {
        panic!("one signature")
    };
    assert_eq!(
        signature.kid(),
        Some("e9bc097a-ce51-4036-9562-d2ade882db0d")
    );
    assert_eq!(
        signature
            .decode()
            .unwrap()
            .verify(&DefaultVerifier, &rfc7515_a3_key()),
        Ok(())
    );
    // A.7: "the same as the second signature of the previous example".
    assert_eq!(
        signature,
        &JsonJws::parse(RFC7515_A6).unwrap().signatures()[1]
    );
}

#[test]
fn serialization_round_trips_in_both_syntaxes() {
    for vector in [RFC7515_A6, RFC7515_A7] {
        let jws = JsonJws::parse(vector).unwrap();
        let text = jws.to_string();

        assert_eq!(text.parse::<JsonJws>().unwrap(), jws);
        assert_eq!(
            serde_json::from_str::<Value>(&text).unwrap(),
            serde_json::from_str::<Value>(vector).unwrap()
        );
        assert_eq!(
            serde_json::to_value(&jws).unwrap(),
            serde_json::from_str::<Value>(vector).unwrap()
        );
    }
}

#[test]
fn syntax_is_changed_on_request() {
    let flattened = JsonJws::parse(RFC7515_A7).unwrap();
    let general = flattened.clone().into_general();

    assert!(!general.is_flattened());
    assert_eq!(general.signatures(), flattened.signatures());
    let value: Value = serde_json::from_str(&general.to_string()).unwrap();
    assert_eq!(value["signatures"].as_array().unwrap().len(), 1);
    assert!(value.get("signature").is_none());
    assert_eq!(general.into_flattened().unwrap(), flattened);

    let two = JsonJws::parse(RFC7515_A6).unwrap();
    assert!(matches!(
        two.into_flattened(),
        Err(JwsError::TooManySignatures { count: 2, max: 1 })
    ));
}

// ---------------------------------------------------------------------------------------------
// Strict parsing
// ---------------------------------------------------------------------------------------------

#[test]
fn members_named_twice_are_refused_at_every_level() {
    let payload = "eyJpc3MiOiJqb2UifQ";
    let twice_in_protected = protected(r#"{"alg":"ES256","kid":"a","kid":"b"}"#);
    for (what, jws) in [
        (
            "top level",
            format!(
                r#"{{"payload":"{payload}","payload":"","protected":"eyJhbGciOiJFUzI1NiJ9","signature":"AA"}}"#
            ),
        ),
        (
            "top level, `signatures`",
            format!(
                r#"{{"payload":"{payload}","signatures":[],"signatures":[{{"protected":"eyJhbGciOiJFUzI1NiJ9","signature":"AA"}}]}}"#
            ),
        ),
        (
            "signature",
            format!(
                r#"{{"payload":"{payload}","signatures":[{{"protected":"eyJhbGciOiJFUzI1NiJ9","signature":"AA","signature":"AQ"}}]}}"#
            ),
        ),
        (
            "unprotected header",
            format!(
                r#"{{"payload":"{payload}","protected":"eyJhbGciOiJFUzI1NiJ9","header":{{"kid":"a","kid":"b"}},"signature":"AA"}}"#
            ),
        ),
        (
            "ignored member",
            format!(
                r#"{{"payload":"{payload}","protected":"eyJhbGciOiJFUzI1NiJ9","signature":"AA","x":{{"a":1,"a":2}}}}"#
            ),
        ),
    ] {
        let error = JsonJws::parse(&jws).unwrap_err();
        assert!(
            matches!(
                &error,
                JwsError::InvalidJsonSerialization {
                    source: Some(_),
                    ..
                }
            ),
            "{what}: {error:?}"
        );
        assert!(
            error.to_string().contains("appears twice"),
            "{what}: {error}"
        );
    }

    let error = JsonJws::parse(&flattened(&twice_in_protected, None)).unwrap_err();
    assert!(
        matches!(
            &error,
            JwsError::InvalidHeader {
                source: Some(_),
                ..
            }
        ),
        "{error:?}"
    );
    assert!(error.to_string().contains("`kid` appears twice"), "{error}");
}

#[test]
fn unknown_shapes_are_refused() {
    let invalid = |jws: &str, expected: &str| {
        let error = JsonJws::parse(jws).unwrap_err();
        assert!(
            matches!(&error, JwsError::InvalidJsonSerialization { reason, .. } if reason.contains(expected)),
            "{jws}: {error:?}"
        );
    };
    invalid("[]", "not a JSON object");
    invalid("\"a.b.c\"", "not a JSON object");
    invalid("", "not JSON");
    invalid("{}", "no `payload`");
    // A detached payload (RFC 7515 Appendix F).
    invalid(
        r#"{"protected":"eyJhbGciOiJFUzI1NiJ9","signature":"AA"}"#,
        "no `payload`",
    );
    invalid(
        r#"{"payload":1,"signatures":[]}"#,
        "`payload` is not a string",
    );
    invalid(r#"{"payload":""}"#, "neither `signatures` nor `signature`");
    invalid(r#"{"payload":"","signatures":[]}"#, "`signatures` is empty");
    invalid(
        r#"{"payload":"","signatures":{}}"#,
        "`signatures` is not an array",
    );
    invalid(
        r#"{"payload":"","signatures":["a.b.c"]}"#,
        "is not an object",
    );
    // The general and the flattened syntax at once (§7.2.2).
    for member in [
        r#""signature":"AA""#,
        r#""protected":"eyJhbGciOiJFUzI1NiJ9""#,
        r#""header":{"kid":"a"}"#,
    ] {
        invalid(
            &format!(
                r#"{{"payload":"","signatures":[{{"protected":"eyJhbGciOiJFUzI1NiJ9","signature":"AA"}}],{member}}}"#
            ),
            "next to the members of the flattened syntax",
        );
    }
    invalid(
        r#"{"payload":"","protected":"eyJhbGciOiJFUzI1NiJ9"}"#,
        "no `signature`",
    );
    invalid(
        r#"{"payload":"","protected":"eyJhbGciOiJFUzI1NiJ9","signature":7}"#,
        "`signature` is not a string",
    );
    invalid(
        r#"{"payload":"","protected":{"alg":"ES256"},"signature":"AA"}"#,
        "`protected` is not a string",
    );
    invalid(
        r#"{"payload":"","protected":"eyJhbGciOiJFUzI1NiJ9","header":"kid","signature":"AA"}"#,
        "`header` is not an object",
    );
    // §7.2.1: `header` is absent when it would be empty.
    invalid(
        r#"{"payload":"","protected":"eyJhbGciOiJFUzI1NiJ9","header":{},"signature":"AA"}"#,
        "`header` is empty",
    );

    for (part, jws) in [
        (
            "payload",
            r#"{"payload":"e30=","protected":"eyJhbGciOiJFUzI1NiJ9","signature":"AA"}"#,
        ),
        (
            "payload",
            r#"{"payload":"{}","protected":"eyJhbGciOiJFUzI1NiJ9","signature":"AA"}"#,
        ),
        (
            "protected header",
            r#"{"payload":"","protected":"eyJhbGciOiJFUzI1NiJ9=","signature":"AA"}"#,
        ),
        (
            "signature",
            r#"{"payload":"","protected":"eyJhbGciOiJFUzI1NiJ9","signature":"A+"}"#,
        ),
    ] {
        let error = JsonJws::parse(jws).unwrap_err();
        assert!(
            matches!(error, JwsError::InvalidBase64Url { part: found } if found == part),
            "{jws}: {error:?}"
        );
    }
}

#[test]
fn members_that_are_not_understood_are_ignored_and_not_kept() {
    let jws = changed(RFC7515_A6, "", |jws| {
        jws["extension"] = json!({"a": [1, 2]});
        jws["signatures"][0]["extension"] = json!(true);
    });

    let parsed = JsonJws::parse(&jws).unwrap();

    assert_eq!(parsed, JsonJws::parse(RFC7515_A6).unwrap());
    assert!(!parsed.to_string().contains("extension"));
}

#[test]
fn the_number_of_signatures_is_bounded() {
    let signature = json!({"protected": "eyJhbGciOiJFUzI1NiJ9", "signature": "AA"});
    let with = |count: usize| {
        json!({"payload": "", "signatures": vec![signature.clone(); count]}).to_string()
    };

    assert_eq!(JsonJws::MAX_SIGNATURES, 8);
    assert_eq!(JsonJws::parse(&with(8)).unwrap().signatures().len(), 8);
    assert!(matches!(
        JsonJws::parse(&with(9)),
        Err(JwsError::TooManySignatures { count: 9, max: 8 })
    ));
    assert!(matches!(
        JsonJws::parse(&with(10_000)),
        Err(JwsError::TooManySignatures {
            count: 10_000,
            max: 8
        })
    ));
}

#[test]
fn the_algorithm_must_be_in_a_protected_header() {
    let header_error = |jws: &str, expected: &str| {
        let error = JsonJws::parse(jws).unwrap_err();
        assert!(
            matches!(&error, JwsError::InvalidHeader { reason, .. } if reason.contains(expected)),
            "{jws}: {error:?}"
        );
    };
    // RFC 7515 lets `alg` stand in the unprotected header alone; no signature covers it there.
    header_error(
        r#"{"payload":"","header":{"alg":"ES256"},"signature":"AA"}"#,
        "no protected header",
    );
    header_error(
        &flattened(
            &protected(r#"{"typ":"JWT"}"#),
            Some(&json!({"alg": "ES256"})),
        ),
        "no `alg` in the protected header",
    );
    // §7.2.1 has `protected` absent when it would be empty.
    header_error(&flattened("", None), "not JSON");
    header_error(&flattened(&protected("{}"), None), "no `alg`");
    header_error(&flattened(&protected("[]"), None), "not a JSON object");
    header_error(&flattened(&protected("{\"alg\":"), None), "not JSON");
    assert!(matches!(
        JsonJws::parse(&flattened(&protected(r#"{"alg":256}"#), None)),
        Err(JwsError::UnsupportedAlgorithm(alg)) if alg == "256"
    ));
}

#[test]
fn protected_and_unprotected_header_must_be_disjoint() {
    for (name, value) in [
        ("alg", json!("ES256")),
        ("alg", json!("none")),
        ("kid", json!("a")),
        ("typ", json!("JWT")),
    ] {
        let jws = flattened(
            &protected(r#"{"alg":"ES256","kid":"a","typ":"JWT"}"#),
            Some(&json!({ name: value })),
        );
        assert!(
            matches!(
                JsonJws::parse(&jws),
                Err(JwsError::DuplicateHeaderParameter(found)) if found == name
            ),
            "{name}"
        );
    }
    // The second signature of a JWS is held to it like the first.
    let jws = changed(RFC7515_A6, "/signatures/1/header", |header| {
        header["alg"] = json!("ES256");
    });
    assert!(matches!(
        JsonJws::parse(&jws),
        Err(JwsError::DuplicateHeaderParameter(name)) if name == "alg"
    ));
}

#[test]
fn parameters_that_must_be_protected_are_refused_in_an_unprotected_header() {
    for name in ["crit", "b64"] {
        let jws = flattened(
            &protected(r#"{"alg":"ES256"}"#),
            Some(&json!({ name: if name == "crit" { json!(["exp"]) } else { json!(true) } })),
        );
        let error = JsonJws::parse(&jws).unwrap_err();
        assert!(
            matches!(&error, JwsError::InvalidHeader { reason, .. } if reason.contains(name)),
            "{name}: {error:?}"
        );
    }
    // An unencoded payload (RFC 7797) would make `payload` something else than base64url.
    assert!(matches!(
        JsonJws::parse(&flattened(
            &protected(r#"{"alg":"ES256","b64":false,"crit":["b64"]}"#),
            None
        )),
        Err(JwsError::UnencodedPayload)
    ));
    JsonJws::parse(&flattened(
        &protected(r#"{"alg":"ES256","b64":true}"#),
        None,
    ))
    .unwrap();
}

#[test]
fn a_signature_this_crate_cannot_verify_parses_and_is_refused_when_used() {
    // An algorithm this crate does not know, and a critical extension: the signatures parse,
    // so that the other one can be verified, and say why they cannot be when asked.
    let jws = changed(RFC7515_A6, "/signatures", |signatures| {
        signatures[0]["protected"] = json!(protected(r#"{"alg":"SLH-DSA-SHA2-128s"}"#));
        signatures.as_array_mut().unwrap().push(json!({
            "protected": protected(r#"{"alg":"ES256","crit":["exp"],"exp":1}"#),
            "signature": "AA"
        }));
    });

    let jws = JsonJws::parse(&jws).unwrap();

    let [unknown, es256, critical] = jws.signatures() else {
        panic!("three signatures")
    };
    assert_eq!(
        (unknown.alg_name(), unknown.alg()),
        ("SLH-DSA-SHA2-128s", None)
    );
    assert_eq!(unknown.kid(), Some("2010-12-29"));
    assert!(matches!(
        unknown.header(),
        Err(JwsError::UnsupportedAlgorithm(alg)) if alg == "SLH-DSA-SHA2-128s"
    ));
    assert!(matches!(
        unknown.decode(),
        Err(JwsError::UnsupportedAlgorithm(_))
    ));
    assert!(unknown.to_compact().starts_with(unknown.protected()));

    assert_eq!(critical.alg(), Some(JwsAlgorithm::ES256));
    assert!(matches!(
        critical.header(),
        Err(JwsError::UnsupportedCritical(names)) if names == ["exp"]
    ));
    assert!(matches!(
        critical.decode(),
        Err(JwsError::UnsupportedCritical(_))
    ));

    assert_eq!(
        es256
            .decode()
            .unwrap()
            .verify(&DefaultVerifier, &rfc7515_a3_key()),
        Ok(())
    );
}

// ---------------------------------------------------------------------------------------------
// Producing one
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn encode_json_signs_one_payload_with_every_signer() {
    let ed25519 = Ed25519Signer::rfc8037().with_kid("did:example:issuer#ed25519");
    let es256 = Es256Signer::rfc7515_a3().with_kid("did:example:issuer#p256");
    let headers = [
        JwsHeader::for_signer(&ed25519).with_typ("example"),
        JwsHeader::for_signer(&es256).with_typ("example"),
    ];

    let jws = encode_json(
        RFC7515_PAYLOAD,
        &[(&headers[0], &ed25519), (&headers[1], &es256)],
    )
    .await
    .unwrap();

    assert!(!jws.is_flattened());
    assert_eq!(jws.payload(), RFC7515_PAYLOAD);
    let [first, second] = jws.signatures() else {
        panic!("two signatures")
    };
    assert_eq!(first.header().unwrap(), headers[0]);
    assert_eq!(second.header().unwrap(), headers[1]);
    assert!(first.unprotected_header().is_empty() && second.unprotected_header().is_empty());
    assert_eq!(
        first
            .decode()
            .unwrap()
            .verify(&DefaultVerifier, &ed25519.public_jwk()),
        Ok(())
    );
    assert_eq!(
        second
            .decode()
            .unwrap()
            .verify(&DefaultVerifier, &es256.public_jwk()),
        Ok(())
    );
    // Each signature is the one `encode_compact` makes of the same header: EdDSA signs
    // deterministically.
    assert_eq!(
        first.to_compact(),
        encode_compact(&headers[0], RFC7515_PAYLOAD, &ed25519)
            .await
            .unwrap()
    );
    // The signatures do not verify each other's input.
    assert_eq!(
        verify_at(&jws, 1, &ed25519.public_jwk()),
        Err(VerificationError::Key(
            identity_kit::jose::JwkError::UnexpectedKeyType {
                expected: "P-256",
                kty: "OKP".to_owned(),
                crv: Some("Ed25519".to_owned()),
            }
        ))
    );
    assert_eq!(jws.to_string().parse::<JsonJws>().unwrap(), jws);
}

/// Verifies the signature of `jws` at `index` with `key`.
fn verify_at(jws: &JsonJws, index: usize, key: &Jwk) -> Result<(), VerificationError> {
    jws.signatures()[index]
        .decode()
        .unwrap()
        .verify(&DefaultVerifier, key)
}

#[tokio::test]
async fn encode_json_refuses_what_it_cannot_serialize() {
    let ed25519 = Ed25519Signer::rfc8037();
    let es256 = Es256Signer::rfc7515_a3();
    let eddsa = JwsHeader::new(JwsAlgorithm::EdDSA);

    assert!(matches!(
        encode_json(b"{}", &[]).await,
        Err(JwsError::InvalidJsonSerialization { reason, .. }) if reason == "no signer"
    ));
    let nine: Vec<_> = (0..9).map(|_| (&eddsa, &ed25519 as _)).collect();
    assert!(matches!(
        encode_json(b"{}", &nine).await,
        Err(JwsError::TooManySignatures { count: 9, max: 8 })
    ));
    assert_eq!(
        encode_json(b"{}", &nine[..8])
            .await
            .unwrap()
            .signatures()
            .len(),
        8
    );
    assert!(matches!(
        encode_json(b"{}", &[(&eddsa, &ed25519), (&eddsa, &es256)]).await,
        Err(JwsError::AlgorithmMismatch {
            header: JwsAlgorithm::EdDSA,
            signer: JwsAlgorithm::ES256
        })
    ));
    let mut unencoded = eddsa.clone();
    unencoded.additional.insert("b64".to_owned(), json!(false));
    assert!(matches!(
        encode_json(b"{}", &[(&unencoded, &ed25519)]).await,
        Err(JwsError::UnencodedPayload)
    ));
    // A parameter both in a field and under `additional` would be serialized twice.
    let mut twice = eddsa.clone().with_typ("a");
    twice.additional.insert("typ".to_owned(), json!("b"));
    assert!(matches!(
        encode_json(b"{}", &[(&twice, &ed25519)]).await,
        Err(JwsError::InvalidHeader { .. })
    ));
}

#[tokio::test]
async fn a_compact_jws_converts_to_the_flattened_syntax_and_back() {
    let es256 = Es256Signer::rfc7515_a3().with_kid("key-1");
    let header = JwsHeader::for_signer(&es256).with_typ("example");
    let token = encode_compact(&header, RFC7515_PAYLOAD, &es256)
        .await
        .unwrap();
    let compact = CompactJws::decode(&token).unwrap();

    let jws = JsonJws::from_compact(&compact).unwrap();

    assert!(jws.is_flattened());
    assert_eq!(jws.payload(), RFC7515_PAYLOAD);
    let [signature] = jws.signatures() else {
        panic!("one signature")
    };
    assert_eq!(signature.to_compact(), token);
    assert_eq!(signature.header().unwrap(), header);
    assert!(signature.unprotected_header().is_empty());
    let value: Value = serde_json::from_str(&jws.to_string()).unwrap();
    assert!(value.get("header").is_none() && value.get("signatures").is_none());

    // A compact JWS whose header names a parameter twice decodes (RFC 7515 §4 permits the
    // last one to win) and has no JSON serialization here.
    let twice = format!(
        "{}.e30.AA",
        protected(r#"{"alg":"ES256","kid":"a","kid":"b"}"#)
    );
    let compact = CompactJws::decode(&twice).unwrap();
    assert!(matches!(
        JsonJws::from_compact(&compact),
        Err(JwsError::InvalidHeader { .. })
    ));
}

#[test]
fn unprotected_header_parameters_are_set_and_removed() {
    let mut jws = JsonJws::parse(RFC7515_A6).unwrap();

    assert_eq!(jws.set_unprotected(1, "x", json!([1])).unwrap(), None);
    assert_eq!(
        jws.set_unprotected(1, "x", json!([2])).unwrap(),
        Some(json!([1]))
    );
    assert_eq!(jws.signatures()[1].unprotected_header()["x"], json!([2]));
    assert!(jws.signatures()[0].unprotected_header().get("x").is_none());
    assert!(matches!(
        jws.set_unprotected(0, "alg", json!("none")),
        Err(JwsError::DuplicateHeaderParameter(name)) if name == "alg"
    ));
    for name in ["crit", "b64"] {
        assert!(matches!(
            jws.set_unprotected(0, name, json!(null)),
            Err(JwsError::InvalidHeader { .. })
        ));
    }
    assert!(matches!(
        jws.set_unprotected(2, "x", json!(1)),
        Err(JwsError::InvalidJsonSerialization { .. })
    ));
    // No signature covers an unprotected header: both still verify.
    assert_eq!(verify_at(&jws, 1, &rfc7515_a3_key()), Ok(()));
    assert_eq!(jws.to_string().parse::<JsonJws>().unwrap(), jws);

    assert_eq!(jws.remove_unprotected(1, "x"), Some(json!([2])));
    assert_eq!(jws.remove_unprotected(1, "x"), None);
    assert_eq!(jws.remove_unprotected(7, "kid"), None);
    assert_eq!(jws, JsonJws::parse(RFC7515_A6).unwrap());

    // A header left empty is absent from the serialization (§7.2.1).
    assert_eq!(jws.remove_unprotected(0, "kid"), Some(json!("2010-12-29")));
    let value: Value = serde_json::from_str(&jws.to_string()).unwrap();
    assert!(value["signatures"][0].get("header").is_none());
    assert_eq!(jws.to_string().parse::<JsonJws>().unwrap(), jws);
}
