//! The JWS JSON Serialization (RFC 7515 §7.2): the general example of RFC 7515 Appendix A.6
//! and the flattened one of Appendix A.7, verified with the keys of Appendix A.2 and A.3, and
//! what the parser refuses.

mod common;

use identity_kit::jose::{
    CompactJws, DefaultVerifier, JsonJws, Jwk, JwkError, JwsAlgorithm, JwsError, JwsHeader, Signer,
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
fn rfc7515_a6_general_serialization_parses_and_each_signature_verifies_where_its_algorithm_is_built()
 {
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
    // A.6.3 has the JOSE Header of a signature as the union of the two. Here each parameter
    // is read from the header it stands in: the `kid`s are unprotected, the `alg`s protected.
    assert_eq!(
        (rs256.alg_name(), rs256.alg()),
        ("RS256", Some(JwsAlgorithm::RS256))
    );
    assert_eq!(
        (rs256.protected_kid(), rs256.unprotected_kid()),
        (None, Some("2010-12-29"))
    );
    assert_eq!(
        (es256.protected_kid(), es256.unprotected_kid()),
        (None, Some("e9bc097a-ce51-4036-9562-d2ade882db0d"))
    );

    // Each signature is the one of the compact JWS of Appendix A.2 and A.3.
    assert_eq!(rs256.signature().len(), 256);
    assert_eq!(es256.signature().len(), 64);
    assert_eq!(
        es256.signing_input(),
        b"eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ"
    );
    // What the signature secures is the compact JWS of Appendix A.3, and its header there
    // is the protected one: the unprotected `kid` is no part of it.
    let compact = es256.decode().unwrap();
    assert_eq!(
        compact.as_str(),
        "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q"
    );
    assert_eq!(compact.header(), &JwsHeader::new(JwsAlgorithm::ES256));
    // The conversion to the compact serialization would lose the `kid`, and is refused.
    assert!(matches!(
        es256.to_compact(),
        Err(JwsError::InvalidJsonSerialization { reason, .. }) if reason.contains(r#""kid""#)
    ));
    assert_eq!(compact.verify(&DefaultVerifier, &rfc7515_a3_key()), Ok(()));
    // The key of one signature does not verify the other.
    assert!(matches!(
        compact.verify(&DefaultVerifier, &rfc7515_a2_key()),
        Err(VerificationError::Key(JwkError::UnexpectedKeyType { kty, .. })) if kty == "RSA"
    ));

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
        signature.unprotected_kid(),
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
fn a_flattened_jws_parses_only_with_a_header_the_general_syntax_holds() {
    // An unprotected header of `depth` nested containers, itself counted.
    let nested = |depth: usize| {
        let mut header = json!({"x": "y"});
        for _ in 1..depth {
            header = json!({ "x": header });
        }
        header
    };
    let protected = protected(r#"{"alg":"ES256"}"#);

    let deepest = JsonJws::parse(&flattened(&protected, Some(&nested(124)))).unwrap();
    let general = deepest.clone().into_general();
    assert_eq!(JsonJws::parse(&general.to_string()).unwrap(), general);
    assert_eq!(
        JsonJws::parse(&general.to_string())
            .unwrap()
            .into_flattened()
            .unwrap(),
        deepest
    );

    // One more, and the general syntax would nest beyond what `serde_json` reads.
    let too_deep = flattened(&protected, Some(&nested(125)));
    assert!(matches!(
        JsonJws::parse(&too_deep),
        Err(JwsError::InvalidJsonSerialization { reason, .. }) if reason.contains("nests")
    ));
    let general = json!({
        "payload": "",
        "signatures": [{ "protected": protected, "header": nested(125), "signature": "AA" }]
    });
    assert!(serde_json::from_str::<Value>(&general.to_string()).is_err());

    // An unprotected header edited in place is held to the same depth: the header object is
    // one container more than its deepest parameter.
    let mut edited = JsonJws::parse(&flattened(&protected, None)).unwrap();
    edited.set_unprotected(0, "x", nested(123)).unwrap();
    let general = edited.clone().into_general();
    assert_eq!(JsonJws::parse(&edited.to_string()).unwrap(), edited);
    assert_eq!(JsonJws::parse(&general.to_string()).unwrap(), general);
    assert!(matches!(
        edited.set_unprotected(0, "y", nested(124)),
        Err(JwsError::InvalidJsonSerialization { reason, .. }) if reason.contains("nests")
    ));
    assert_eq!(
        edited.signatures()[0]
            .unprotected_header()
            .keys()
            .collect::<Vec<_>>(),
        ["x"]
    );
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
    assert!(
        error.to_string().contains(r#"member "kid" appears twice"#),
        "{error}"
    );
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
    // `null` is a value of the wrong type, not an absent member.
    invalid(
        r#"{"payload":null,"protected":"eyJhbGciOiJFUzI1NiJ9","signature":"AA"}"#,
        "`payload` is not a string",
    );
    invalid(
        r#"{"payload":"","protected":"eyJhbGciOiJFUzI1NiJ9","header":null,"signature":"AA"}"#,
        "`header` is not an object",
    );
    invalid(
        r#"{"payload":"","signatures":null}"#,
        "`signatures` is not an array",
    );
    invalid(r#"{"payload":"","signatures":[null]}"#, "is not an object");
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
            matches!(&error, JwsError::InvalidJsonSerialization { reason, .. } if reason.contains(name)),
            "{name}: {error:?}"
        );
        // The message names the header the parameter stands in.
        assert_eq!(
            error.to_string(),
            format!(
                "invalid JWS JSON Serialization: `{name}` in an unprotected header; it must be \
                 integrity-protected"
            )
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
    // `b64: true` is what a JWS without `b64` is. With `crit` naming it, as RFC 7797 §6
    // requires of a producer, the signature parses and cannot be decoded: this crate
    // understands no critical extension.
    JsonJws::parse(&flattened(
        &protected(r#"{"alg":"ES256","b64":true}"#),
        None,
    ))
    .unwrap()
    .first_signature()
    .decode()
    .unwrap();
    let critical = JsonJws::parse(&flattened(
        &protected(r#"{"alg":"ES256","b64":true,"crit":["b64"]}"#),
        None,
    ))
    .unwrap();
    assert!(matches!(
        critical.first_signature().decode(),
        Err(JwsError::UnsupportedCritical(names)) if names == ["b64"]
    ));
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
    assert_eq!(unknown.unprotected_kid(), Some("2010-12-29"));
    assert!(matches!(
        unknown.decode(),
        Err(JwsError::UnsupportedAlgorithm(alg)) if alg == "SLH-DSA-SHA2-128s"
    ));

    assert_eq!(critical.alg(), Some(JwsAlgorithm::ES256));
    assert!(matches!(
        critical.decode(),
        Err(JwsError::UnsupportedCritical(names)) if names == ["exp"]
    ));
    // Nothing in the way of converting it: the compact serialization carries the same
    // header.
    assert!(
        critical
            .to_compact()
            .unwrap()
            .starts_with(critical.protected())
    );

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
    assert_eq!(first.decode().unwrap().header(), &headers[0]);
    assert_eq!(second.decode().unwrap().header(), &headers[1]);
    assert_eq!(first.protected_kid(), Some("did:example:issuer#ed25519"));
    assert_eq!(first.unprotected_kid(), None);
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
        first.to_compact().unwrap(),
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
    // A critical extension would not be read back.
    let mut critical = eddsa.clone();
    critical.crit = Some(vec!["exp".to_owned()]);
    assert!(matches!(
        encode_json(b"{}", &[(&critical, &ed25519)]).await,
        Err(JwsError::UnsupportedCritical(names)) if names == ["exp"]
    ));
}

/// A signer that counts how often it is asked to sign.
struct Counting<S>(S, std::sync::atomic::AtomicUsize);

#[async_trait::async_trait]
impl<S: Signer> Signer for Counting<S> {
    fn alg(&self) -> JwsAlgorithm {
        self.0.alg()
    }

    fn kid(&self) -> Option<&str> {
        self.0.kid()
    }

    async fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, identity_kit::jose::SignError> {
        self.1.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.0.sign(signing_input).await
    }
}

#[tokio::test]
async fn encode_json_checks_every_header_before_it_signs() {
    let first = Counting(Ed25519Signer::rfc8037(), 0.into());
    let eddsa = JwsHeader::new(JwsAlgorithm::EdDSA);
    let es256 = Es256Signer::rfc7515_a3();
    let mut critical = eddsa.clone();
    critical.crit = Some(vec!["exp".to_owned()]);
    let mut unencoded = eddsa.clone();
    unencoded.additional.insert("b64".to_owned(), json!(false));
    let mut twice = eddsa.clone().with_typ("a");
    twice.additional.insert("typ".to_owned(), json!("b"));

    // The second header is refused each time: the first signer has signed nothing.
    for (bad, signer) in [
        (&critical, &first as &dyn Signer),
        (&unencoded, &first),
        (&twice, &first),
        (&eddsa, &es256),
    ] {
        encode_json(b"{}", &[(&eddsa, &first), (bad, signer)])
            .await
            .unwrap_err();
    }
    assert_eq!(first.1.load(std::sync::atomic::Ordering::Relaxed), 0);

    encode_json(b"{}", &[(&eddsa, &first), (&eddsa, &first)])
        .await
        .unwrap();
    assert_eq!(first.1.load(std::sync::atomic::Ordering::Relaxed), 2);
}

#[tokio::test]
async fn encode_json_reads_each_header_back_before_it_signs() {
    let first = Counting(Ed25519Signer::rfc8037(), 0.into());
    let eddsa = JwsHeader::new(JwsAlgorithm::EdDSA);
    let with = |name: &str, value: Value| {
        let mut header = eddsa.clone();
        header.additional.insert(name.to_owned(), value);
        header
    };
    // RFC 8037 Appendix A.1, with and without its private part.
    let private: Jwk = serde_json::from_value(json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "d": "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A",
        "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
    }))
    .unwrap();
    let mut private_field = eddsa.clone();
    private_field.jwk = Some(private.clone());

    for (bad, expected) in [
        // RFC 7797 §6 has `crit` name `b64`, which this crate does not write.
        (with("b64", json!(true)), "`b64`"),
        // A `jwk` is a public key (RFC 7515 §4.1.3), as a field or under `additional`.
        (private_field, "private key"),
        (
            with("jwk", serde_json::to_value(&private).unwrap()),
            "private key",
        ),
        // A registered parameter under `additional` is held to the type of its field, and is
        // not `null`: `crit` is an array when it is there (RFC 7515 §4.1.11).
        (with("kid", json!(1)), "malformed"),
        (with("crit", Value::Null), "`crit` is null"),
        (with("kid", Value::Null), "`kid` is null"),
        (with("jwk", Value::Null), "`jwk` is null"),
    ] {
        let error = encode_json(b"{}", &[(&eddsa, &first), (&bad, &first)])
            .await
            .unwrap_err();
        assert!(
            matches!(&error, JwsError::InvalidHeader { reason, .. } if reason.contains(expected)),
            "{expected}: {error:?}"
        );
    }
    // `crit` under `additional` is the `crit` of the field.
    assert!(matches!(
        encode_json(
            b"{}",
            &[(&eddsa, &first), (&with("crit", json!(["exp"])), &first)]
        )
        .await,
        Err(JwsError::UnsupportedCritical(names)) if names == ["exp"]
    ));
    assert_eq!(first.1.load(std::sync::atomic::Ordering::Relaxed), 0);

    // The public key is what a header carries.
    let mut public = eddsa.clone();
    public.jwk = Some(private.public());
    let jws = encode_json(b"{}", &[(&public, &first)]).await.unwrap();
    assert_eq!(
        jws.first_signature().decode().unwrap().header().jwk,
        Some(private.public())
    );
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
    assert_eq!(signature.to_compact().unwrap(), token);
    assert_eq!(signature.decode().unwrap().header(), &header);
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
            Err(JwsError::InvalidJsonSerialization { .. })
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

#[test]
fn removing_an_unprotected_parameter_keeps_the_order_of_the_others() {
    let mut jws = JsonJws::parse(RFC7515_A7).unwrap();
    for name in ["a", "b", "c"] {
        jws.set_unprotected(0, name, json!(name)).unwrap();
    }

    assert_eq!(
        jws.remove_unprotected(0, "kid"),
        Some(json!("e9bc097a-ce51-4036-9562-d2ade882db0d"))
    );

    let names: Vec<&str> = jws
        .first_signature()
        .unprotected_header()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(names, ["a", "b", "c"]);
    assert!(
        jws.to_string()
            .contains(r#""header":{"a":"a","b":"b","c":"c"}"#)
    );
}

#[test]
fn a_signature_is_removed_and_the_last_one_stays() {
    let mut jws = JsonJws::parse(RFC7515_A6).unwrap();

    assert!(matches!(
        jws.remove_signature(2),
        Err(JwsError::InvalidJsonSerialization { reason, .. }) if reason == "no signature at index 2"
    ));
    let removed = jws.remove_signature(0).unwrap();

    assert_eq!(removed.alg(), Some(JwsAlgorithm::RS256));
    let [es256] = jws.signatures() else {
        panic!("one signature")
    };
    assert_eq!(es256.alg(), Some(JwsAlgorithm::ES256));
    // What stays verifies as before, and is still the general syntax.
    assert_eq!(verify_at(&jws, 0, &rfc7515_a3_key()), Ok(()));
    assert!(!jws.is_flattened());
    assert_eq!(jws.to_string().parse::<JsonJws>().unwrap(), jws);
    // A JWS has at least one signature.
    assert!(matches!(
        jws.remove_signature(0),
        Err(JwsError::InvalidJsonSerialization { reason, .. })
            if reason == "the only signature of a JWS cannot be removed"
    ));
    assert_eq!(jws.signatures().len(), 1);
}

#[test]
fn the_bound_on_signatures_is_held_while_the_text_is_read() {
    // Two million entries: refused by their number, with none of them built. What the
    // entries are does not matter beyond the bound, and a JSON error after it is still one.
    let mut text = String::from(r#"{"payload":"","signatures":["#);
    for index in 0..2_000_000 {
        if index > 0 {
            text.push(',');
        }
        text.push_str("{}");
    }
    assert!(matches!(
        JsonJws::parse(&format!("{text}]}}")),
        Err(JwsError::TooManySignatures {
            count: 2_000_000,
            max: 8
        })
    ));
    assert!(matches!(
        JsonJws::parse(&format!("{text},1,[2],\"3\"]}}")),
        Err(JwsError::TooManySignatures {
            count: 2_000_003,
            max: 8
        })
    ));
    assert!(matches!(
        JsonJws::parse(&text),
        Err(JwsError::TooManySignatures { .. } | JwsError::InvalidJsonSerialization { .. })
    ));
    // A member of that name further down is not the list of signatures.
    let nested = format!(
        r#"{{"payload":"","protected":"eyJhbGciOiJFUzI1NiJ9","signature":"AA","x":{{"signatures":[{}]}}}}"#,
        vec!["1"; 20].join(",")
    );
    assert_eq!(JsonJws::parse(&nested).unwrap().signatures().len(), 1);
}

#[test]
fn members_that_are_not_understood_are_held_to_the_rule_on_names_and_not_built() {
    // Unknown members of any shape and size are skipped; a name given twice in one is still
    // refused, as is text that is not JSON.
    let deep = format!("{}{}", "[".repeat(100), "]".repeat(100));
    let jws = format!(
        r#"{{"x":{deep},"payload":"","y":{{"z":[1e3,-0,null,"\ud83d\ude00"]}},"signatures":[{{"q":{deep},"protected":"eyJhbGciOiJFUzI1NiJ9","signature":"AA"}}]}}"#
    );
    let parsed = JsonJws::parse(&jws).unwrap();
    assert_eq!(
        parsed.to_string(),
        r#"{"payload":"","signatures":[{"protected":"eyJhbGciOiJFUzI1NiJ9","signature":"AA"}]}"#
    );
    for bad in [r#"{"a":1,"a":2}"#, "1e999", r#""\ud800""#] {
        let jws = format!(
            r#"{{"payload":"","protected":"eyJhbGciOiJFUzI1NiJ9","signature":"AA","x":{bad}}}"#
        );
        assert!(
            matches!(
                JsonJws::parse(&jws),
                Err(JwsError::InvalidJsonSerialization {
                    source: Some(_),
                    ..
                })
            ),
            "{bad}"
        );
    }
}

#[test]
fn token_text_in_a_message_is_quoted_and_cut() {
    // A member name and an algorithm name with a line break: escaped in the message.
    let error = JsonJws::parse("{\"payload\":\"\",\"a\\nb\":1,\"a\\nb\":2}").unwrap_err();
    assert!(
        error
            .to_string()
            .ends_with(r#"member "a\nb" appears twice at line 1 column 32"#),
        "{error}"
    );
    let alg = format!("X\n{}", "y".repeat(100));
    let jws = flattened(&protected(&json!({ "alg": alg }).to_string()), None);
    let error = JsonJws::parse(&jws)
        .unwrap()
        .first_signature()
        .decode()
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        format!(r#"unsupported JWS algorithm "X\n{}"…"#, "y".repeat(62))
    );
    let mut jws = JsonJws::parse(RFC7515_A7).unwrap();
    let error = jws.set_unprotected(0, "alg", json!(1)).unwrap_err();
    assert_eq!(
        error.to_string(),
        r#"header parameter "alg" is in both the protected and the unprotected header"#
    );
}
