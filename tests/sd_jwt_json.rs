//! The JWS JSON Serialization of an SD-JWT (RFC 9901 §8): the flattened examples of §8.2 and
//! the general one of §8.3, their signatures verified with the key of RFC 9901 Appendix A.5
//! (which is the key of the first signature of §8.3 only) and their key binding JWTs with the
//! key in `cnf`, and what the parser refuses.
#![cfg(feature = "sd-jwt")]

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};

use identity_kit::claim_path;
use identity_kit::jose::{
    DefaultVerifier, JsonJws, JsonSignature, Jwk, JwsAlgorithm, JwsError, JwsHeader, SignError,
    Signer, VerificationError,
};
use identity_kit::sd_jwt_vc::{
    Disclosure, HashAlgorithm, KeyBinding, SdJwt, SdJwtBuilder, SdJwtError, SdJwtJson,
};
use identity_kit::vc::{JwtClaims, Timestamp};
use serde_json::{Value, json};

use common::{Ed25519Signer, Es256Signer, encode};

/// RFC 9901 §8.2, the SD-JWT as issued.
const RFC9901_8_2_ISSUED: &str =
    include_str!("vectors/sd_jwt_json/rfc9901_8_2_flattened_issued.json");
/// RFC 9901 §8.2, the SD-JWT+KB with two disclosures.
const RFC9901_8_2_PRESENTED: &str =
    include_str!("vectors/sd_jwt_json/rfc9901_8_2_flattened_presented.json");
/// RFC 9901 §8.3, the presentation with two signatures.
const RFC9901_8_3: &str = include_str!("vectors/sd_jwt_json/rfc9901_8_3_general_presented.json");

/// RFC 9901 Appendix A.5: the key that validates the issuer signatures of the examples.
fn rfc9901_issuer_key() -> Jwk {
    serde_json::from_value(json!({
        "kty": "EC",
        "crv": "P-256",
        "x": "b28d4MwZMjw8-00CG4xfnn9SLMVMM19SlqZpVb_uNtQ",
        "y": "Xv5zWwuoaTgdS6hV43yI6gBwTnjukmFQQnJ_kCxzqk8"
    }))
    .unwrap()
}

/// The holder's key of the examples: the `cnf.jwk` of their payload.
fn rfc9901_holder_key(sd_jwt: &SdJwtJson) -> Jwk {
    serde_json::from_value(sd_jwt.payload().unwrap()["cnf"]["jwk"].clone()).unwrap()
}

/// `vector` with the JSON at `pointer` changed by `change`, serialized.
fn changed(vector: &str, pointer: &str, change: impl FnOnce(&mut Value)) -> String {
    let mut value: Value = serde_json::from_str(vector).unwrap();
    change(value.pointer_mut(pointer).unwrap());
    value.to_string()
}

fn names(sd_jwt: &SdJwtJson) -> Vec<&str> {
    sd_jwt
        .disclosures()
        .iter()
        .filter_map(|disclosure| disclosure.name())
        .collect()
}

fn now() -> Timestamp {
    "2025-05-29T16:47:24Z".parse().unwrap()
}

// ---------------------------------------------------------------------------------------------
// Specification vectors
// ---------------------------------------------------------------------------------------------

#[test]
fn rfc9901_8_2_flattened_sd_jwt_parses_and_its_signature_verifies() {
    let sd_jwt = SdJwtJson::parse(RFC9901_8_2_ISSUED).unwrap();

    assert!(sd_jwt.jws().is_flattened());
    assert_eq!(
        names(&sd_jwt),
        ["sub", "given_name", "family_name", "birthdate"]
    );
    assert_eq!(sd_jwt.key_binding_jwt(), None);
    let [signature] = sd_jwt.signatures() else {
        panic!("one signature")
    };
    // §8.2: `{"alg": "ES256", "typ": "example+sd-jwt"}`.
    let decoded = signature.decode().unwrap();
    assert_eq!(decoded.header().alg, JwsAlgorithm::ES256);
    assert_eq!(decoded.header().typ.as_deref(), Some("example+sd-jwt"));
    assert_eq!(
        signature
            .decode()
            .unwrap()
            .verify(&DefaultVerifier, &rfc9901_issuer_key()),
        Ok(())
    );

    assert_eq!(sd_jwt.hash_algorithm().unwrap(), HashAlgorithm::Sha256);
    let processed = sd_jwt.process().unwrap();
    assert_eq!(processed.payload["iss"], "https://issuer.example.com");
    assert_eq!(processed.payload["sub"], "john_doe_42");
    assert_eq!(processed.payload["given_name"], "John");
    assert_eq!(processed.payload["family_name"], "Doe");
    assert_eq!(processed.payload["birthdate"], "1940-01-01");
    assert!(!processed.payload.contains_key("_sd"));
}

#[test]
fn rfc9901_8_2_flattened_sd_jwt_with_key_binding_parses_and_verifies() {
    let sd_jwt = SdJwtJson::parse(RFC9901_8_2_PRESENTED).unwrap();

    assert_eq!(names(&sd_jwt), ["family_name", "given_name"]);
    let processed = sd_jwt.process().unwrap();
    assert!(processed.payload.contains_key("given_name"));
    assert!(!processed.payload.contains_key("birthdate"));
    assert_eq!(
        sd_jwt.signatures()[0]
            .decode()
            .unwrap()
            .verify(&DefaultVerifier, &rfc9901_issuer_key()),
        Ok(())
    );

    // §8.1: the `sd_hash` is over the compact SD-JWT built from the protected header, the
    // payload, the signature and the disclosures.
    let kb_jwt = sd_jwt.key_binding_jwt().unwrap().decode().unwrap();
    assert_eq!(kb_jwt.header().typ.as_deref(), Some("kb+jwt"));
    assert_eq!(
        kb_jwt.verify(&DefaultVerifier, &rfc9901_holder_key(&sd_jwt)),
        Ok(())
    );
    let claims: JwtClaims = kb_jwt.claims().unwrap();
    assert_eq!(
        claims.additional["sd_hash"],
        "VjtPsgZpQTRxKJvDpSJ-nXlZKE9Z9LgD4FyCwwoNMRw"
    );
    assert_eq!(
        sd_jwt.sd_hash(HashAlgorithm::Sha256),
        "VjtPsgZpQTRxKJvDpSJ-nXlZKE9Z9LgD4FyCwwoNMRw"
    );

    // The compact SD-JWT+KB of it carries the same key binding JWT under the same `sd_hash`.
    let compact = sd_jwt.to_compact(0).unwrap();
    assert_eq!(compact.key_binding_jwt(), sd_jwt.key_binding_jwt());
    assert_eq!(
        compact.sd_hash(HashAlgorithm::Sha256),
        sd_jwt.sd_hash(HashAlgorithm::Sha256)
    );
    assert_eq!(
        compact.to_string_without_key_binding(),
        sd_jwt.to_compact_string_without_key_binding()
    );
    assert_eq!(compact.to_string().parse::<SdJwt>().unwrap(), compact);
}

#[test]
fn rfc9901_8_3_general_sd_jwt_parses_and_its_first_signature_verifies() {
    let sd_jwt = SdJwtJson::parse(RFC9901_8_3).unwrap();

    assert!(!sd_jwt.jws().is_flattened());
    assert_eq!(names(&sd_jwt), ["family_name", "given_name"]);
    let [first, second] = sd_jwt.signatures() else {
        panic!("two signatures")
    };
    // The example names the key of each signature in its unprotected header.
    assert_eq!(first.unprotected_kid(), Some("issuer-key-1"));
    assert_eq!(second.unprotected_kid(), Some("issuer-key-2"));
    assert_eq!(first.protected_kid(), None);
    assert_eq!(second.protected_kid(), None);
    assert!(!first.protected_header().contains_key("kid"));
    assert_eq!(
        second.unprotected_header(),
        json!({"kid": "issuer-key-2"}).as_object().unwrap()
    );
    assert_eq!(
        first.decode().unwrap().header().typ.as_deref(),
        Some("example+sd-jwt")
    );
    // Appendix A.5 gives the key of the first signature. The RFC does not publish the key of
    // `issuer-key-2`, so the second one is only known not to be by the first key.
    let verify = |signature: &JsonSignature| {
        signature
            .decode()
            .unwrap()
            .verify(&DefaultVerifier, &rfc9901_issuer_key())
    };
    assert_eq!(verify(first), Ok(()));
    assert_eq!(verify(second), Err(VerificationError::InvalidSignature));
    assert_eq!(second.signature().len(), 64);

    // §8.1 and §8.4: the `sd_hash` is over the first signature.
    let kb_jwt = sd_jwt.key_binding_jwt().unwrap().decode().unwrap();
    assert_eq!(
        kb_jwt.verify(&DefaultVerifier, &rfc9901_holder_key(&sd_jwt)),
        Ok(())
    );
    let claims: JwtClaims = kb_jwt.claims().unwrap();
    assert_eq!(
        claims.additional["sd_hash"],
        "qbyIWP3phVgxEsDRiwdw9W6BJ3dxiPLumcYpPbu4Eb8"
    );
    assert_eq!(
        sd_jwt.sd_hash(HashAlgorithm::Sha256),
        "qbyIWP3phVgxEsDRiwdw9W6BJ3dxiPLumcYpPbu4Eb8"
    );
    assert_eq!(
        sd_jwt.to_compact_string_without_key_binding(),
        format!(
            "{}~{}~{}~",
            first.decode().unwrap().as_str(),
            sd_jwt.disclosures()[0].as_str(),
            sd_jwt.disclosures()[1].as_str()
        )
    );

    // The compact serialization has no place for the `kid` of an unprotected header: neither
    // the SD-JWT nor the signature alone converts.
    for (index, signature) in [first, second].into_iter().enumerate() {
        let error = sd_jwt.to_compact(index).unwrap_err();
        assert!(
            matches!(&error, SdJwtError::Format(reason) if reason.contains(r#""kid""#)),
            "{error:?}"
        );
        let error = signature.to_compact().unwrap_err();
        assert!(
            matches!(
                &error,
                JwsError::InvalidJsonSerialization { reason, .. } if reason.contains("unprotected header")
            ),
            "{error:?}"
        );
    }
}

/// The name of an unprotected header parameter is whatever whoever handled the token wrote:
/// an error that names it quotes it, escaped and cut, so that it cannot pass for part of the
/// message or of a log.
#[test]
fn unprotected_names_are_quoted_and_cut_in_errors() {
    let name = format!("evil\nline {}", "B".repeat(300));
    let shown = format!("{:?}…", &name[..64]);
    let mut value: Value = serde_json::from_str(RFC9901_8_3).unwrap();
    value["signatures"][1]["header"] = json!({ name.as_str(): 1 });
    let sd_jwt = SdJwtJson::parse(&value.to_string()).unwrap();

    assert_eq!(
        sd_jwt.to_compact(1).unwrap_err().to_string(),
        format!(
            "invalid SD-JWT: signature 1 has {shown} in its unprotected header, which the \
             compact serialization cannot carry"
        )
    );
    assert_eq!(
        sd_jwt.signatures()[1].to_compact().unwrap_err().to_string(),
        format!(
            "invalid JWS JSON Serialization: {shown} in the unprotected header, which the \
             compact serialization cannot carry"
        )
    );
}

#[test]
fn serialization_round_trips() {
    for vector in [RFC9901_8_2_ISSUED, RFC9901_8_2_PRESENTED, RFC9901_8_3] {
        let sd_jwt = SdJwtJson::parse(vector).unwrap();
        let text = sd_jwt.to_string();
        let expected: Value = serde_json::from_str(vector).unwrap();

        assert_eq!(text.parse::<SdJwtJson>().unwrap(), sd_jwt);
        assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), expected);
        assert_eq!(serde_json::to_value(&sd_jwt).unwrap(), expected);
        assert_eq!(
            SdJwtJson::from_jws(JsonJws::parse(vector).unwrap()).unwrap(),
            sd_jwt
        );
        assert_eq!(sd_jwt.jws().to_string(), text);
    }
}

// ---------------------------------------------------------------------------------------------
// Strict parsing
// ---------------------------------------------------------------------------------------------

#[test]
fn disclosures_and_kb_jwt_belong_in_the_first_unprotected_header_only() {
    let kb_jwt = SdJwtJson::parse(RFC9901_8_3)
        .unwrap()
        .key_binding_jwt()
        .unwrap()
        .to_string();
    let format_error = |json: &str, expected: &str| {
        let error = SdJwtJson::parse(json).unwrap_err();
        assert!(
            matches!(&error, SdJwtError::Format(reason) if reason.contains(expected)),
            "{expected}: {error:?}"
        );
    };
    // §8.3: "MUST NOT be present in any following unprotected headers".
    format_error(
        &changed(RFC9901_8_3, "/signatures/1/header", |header| {
            header["disclosures"] = json!([]);
        }),
        "`disclosures` in the unprotected header of signature 1",
    );
    format_error(
        &changed(RFC9901_8_3, "/signatures/1/header", |header| {
            header["kb_jwt"] = json!(kb_jwt);
        }),
        "`kb_jwt` in the unprotected header of signature 1",
    );
    // Moved from the first header to the second.
    format_error(
        &changed(RFC9901_8_3, "/signatures", |signatures| {
            let disclosures = signatures[0]["header"]
                .as_object_mut()
                .unwrap()
                .remove("disclosures")
                .unwrap();
            signatures[1]["header"]["disclosures"] = disclosures;
        }),
        "`disclosures` in the unprotected header of signature 1",
    );
    // They are unprotected header parameters (§8.1), in neither signature's protected header.
    for (index, name) in [
        (0, "disclosures"),
        (1, "disclosures"),
        (0, "kb_jwt"),
        (1, "kb_jwt"),
    ] {
        let protected = encode(json!({"alg": "ES256", name: []}).to_string().as_bytes());
        format_error(
            &changed(RFC9901_8_3, &format!("/signatures/{index}"), |signature| {
                signature["protected"] = json!(protected);
                signature["header"].as_object_mut().unwrap().remove(name);
            }),
            &format!("`{name}` in the protected header of signature {index}"),
        );
    }
}

#[test]
fn malformed_disclosures_and_key_binding_jwts_are_refused() {
    let with_disclosures = |disclosures: Value| {
        changed(RFC9901_8_2_ISSUED, "/header", |header| {
            header["disclosures"] = disclosures;
        })
    };
    let first = SdJwtJson::parse(RFC9901_8_2_ISSUED).unwrap().disclosures()[0]
        .as_str()
        .to_owned();

    assert!(matches!(
        SdJwtJson::parse(&with_disclosures(json!("WyJhIl0"))),
        Err(SdJwtError::Format(reason)) if reason == "`disclosures` is not an array"
    ));
    assert!(matches!(
        SdJwtJson::parse(&with_disclosures(json!([first, 7]))),
        Err(SdJwtError::Format(reason)) if reason.contains("not a string")
    ));
    assert!(matches!(
        SdJwtJson::parse(&with_disclosures(json!([first, ""]))),
        Err(SdJwtError::Format(reason)) if reason == "empty disclosure"
    ));
    assert!(matches!(
        SdJwtJson::parse(&with_disclosures(json!([first, first]))),
        Err(SdJwtError::DuplicateDisclosure(disclosure)) if disclosure == first
    ));
    assert!(matches!(
        SdJwtJson::parse(&with_disclosures(json!([first, "bm90IGEgZGlzY2xvc3VyZQ"]))),
        Err(SdJwtError::InvalidDisclosure { .. })
    ));
    // The tilde-separated form of the compact serialization is not the JSON one.
    assert!(matches!(
        SdJwtJson::parse(&with_disclosures(json!([format!("{first}~")]))),
        Err(SdJwtError::InvalidDisclosure { .. })
    ));

    let with_kb_jwt = |kb_jwt: Value| {
        changed(RFC9901_8_2_PRESENTED, "/header", |header| {
            header["kb_jwt"] = kb_jwt;
        })
    };
    assert!(matches!(
        SdJwtJson::parse(&with_kb_jwt(json!({"payload": ""}))),
        Err(SdJwtError::Format(reason)) if reason == "`kb_jwt` is not a string"
    ));
    assert!(matches!(
        SdJwtJson::parse(&with_kb_jwt(json!("a.b"))),
        Err(SdJwtError::Jws(JwsError::InvalidFormat { parts: 2 }))
    ));
    assert!(matches!(
        SdJwtJson::parse(&with_kb_jwt(json!(""))),
        Err(SdJwtError::Jws(_))
    ));

    // What the JWS parser refuses, this one refuses with its error.
    assert!(matches!(
        SdJwtJson::parse(r#"{"payload":"","signatures":[]}"#),
        Err(SdJwtError::Jws(JwsError::InvalidJsonSerialization { .. }))
    ));
    assert!(matches!(
        SdJwtJson::parse("eyJhbGciOiJFUzI1NiJ9.e30.AA~"),
        Err(SdJwtError::Jws(JwsError::InvalidJsonSerialization { .. }))
    ));
}

#[test]
fn an_sd_jwt_without_disclosures_is_read_and_written_with_an_empty_array() {
    let empty = changed(RFC9901_8_2_ISSUED, "/header", |header| {
        header["disclosures"] = json!([]);
    });
    // Without `disclosures`, which here is without an unprotected header: an empty one is
    // not a JWS (RFC 7515 §7.2.1).
    let absent = changed(RFC9901_8_2_ISSUED, "", |jws| {
        jws.as_object_mut().unwrap().remove("header");
    });
    // With another parameter in its place.
    let other = changed(RFC9901_8_2_ISSUED, "/header", |header| {
        *header = json!({"x": 1});
    });
    let sd_jwt = SdJwtJson::parse(&other).unwrap();
    assert!(sd_jwt.disclosures().is_empty());
    assert_eq!(
        serde_json::to_value(&sd_jwt).unwrap()["header"],
        json!({"x": 1, "disclosures": []})
    );

    for json in [&empty, &absent] {
        let sd_jwt = SdJwtJson::parse(json).unwrap();

        assert!(sd_jwt.disclosures().is_empty());
        // RFC 9901 §8.1 has `disclosures` in every SD-JWT: it is written, as an empty array.
        let value: Value = serde_json::from_str(&sd_jwt.to_string()).unwrap();
        assert_eq!(value["header"], json!({"disclosures": []}));
        assert_eq!(
            sd_jwt.signatures()[0].unprotected_header(),
            json!({"disclosures": []}).as_object().unwrap()
        );
        assert_eq!(sd_jwt.to_string().parse::<SdJwtJson>().unwrap(), sd_jwt);
        assert_eq!(sd_jwt, SdJwtJson::parse(&empty).unwrap());
    }
}

#[test]
fn disclosures_and_kb_jwt_outside_the_unprotected_header_are_refused() {
    let presented = SdJwtJson::parse(RFC9901_8_2_PRESENTED).unwrap();
    let disclosures: Vec<&str> = presented
        .disclosures()
        .iter()
        .map(Disclosure::as_str)
        .collect();
    let kb_jwt = presented.key_binding_jwt().unwrap().as_str();
    let refused = |json: &str, name: &str| {
        let error = SdJwtJson::parse(json).unwrap_err();
        assert!(
            matches!(
                &error,
                SdJwtError::Format(reason)
                    if reason.starts_with(&format!("`{name}` is a member of the JWS or of a signature"))
            ),
            "{name}: {error:?}"
        );
        // The JWS alone has no opinion on a member it does not know.
        JsonJws::parse(json).unwrap();
    };

    // The two as members of the JWS, where earlier drafts of the specification had them: with
    // the header parameters gone, that would read as an SD-JWT that discloses nothing.
    for (name, value) in [
        ("disclosures", json!(disclosures)),
        ("kb_jwt", json!(kb_jwt)),
    ] {
        let moved = {
            let mut jws: Value = serde_json::from_str(RFC9901_8_2_PRESENTED).unwrap();
            jws.as_object_mut().unwrap().remove("header");
            jws[name] = value.clone();
            jws.to_string()
        };
        refused(&moved, name);
        // Next to the header parameters as well, and whatever their value is.
        refused(
            &changed(RFC9901_8_2_PRESENTED, "", |jws| jws[name] = value.clone()),
            name,
        );
        refused(
            &changed(RFC9901_8_2_PRESENTED, "", |jws| jws[name] = Value::Null),
            name,
        );
        // As a member of an entry of `signatures`, next to `header`.
        for index in [0, 1] {
            refused(
                &changed(RFC9901_8_3, &format!("/signatures/{index}"), |signature| {
                    signature[name] = value.clone();
                }),
                name,
            );
        }
    }
    // A member of another name is not this crate's to refuse.
    SdJwtJson::parse(&changed(RFC9901_8_2_PRESENTED, "", |jws| {
        jws["_disclosures"] = json!([]);
    }))
    .unwrap();
}

#[test]
fn a_key_binding_jwt_in_an_unknown_algorithm_does_not_parse() {
    let kb_jwt = format!(
        "{}.{}.AA",
        encode(br#"{"alg":"SLH-DSA-SHA2-128s","typ":"kb+jwt"}"#),
        encode(b"{}")
    );
    let json = changed(RFC9901_8_2_PRESENTED, "/header", |header| {
        header["kb_jwt"] = json!(kb_jwt);
    });

    let error = SdJwtJson::parse(&json).unwrap_err();

    assert!(
        matches!(
            &error,
            SdJwtError::Jws(JwsError::UnsupportedAlgorithm(alg)) if alg == "SLH-DSA-SHA2-128s"
        ),
        "{error:?}"
    );
    // The JWS itself parses: the key binding JWT is an SD-JWT matter.
    JsonJws::parse(&json).unwrap();
}

// ---------------------------------------------------------------------------------------------
// Compact and JSON
// ---------------------------------------------------------------------------------------------

#[test]
fn a_flattened_sd_jwt_converts_to_compact_and_back() {
    for vector in [RFC9901_8_2_ISSUED, RFC9901_8_2_PRESENTED] {
        let sd_jwt = SdJwtJson::parse(vector).unwrap();

        let compact = sd_jwt.to_compact(0).unwrap();

        assert_eq!(compact.disclosures(), sd_jwt.disclosures());
        assert_eq!(compact.key_binding_jwt(), sd_jwt.key_binding_jwt());
        assert_eq!(
            compact.jwt().as_str(),
            sd_jwt.signatures()[0].decode().unwrap().as_str()
        );
        assert_eq!(compact.payload().unwrap(), sd_jwt.payload().unwrap());
        assert_eq!(SdJwtJson::from_compact(&compact).unwrap(), sd_jwt);
        assert!(matches!(
            sd_jwt.to_compact(1),
            Err(SdJwtError::Format(reason)) if reason == "no signature at index 1"
        ));
    }
}

#[tokio::test]
async fn each_signature_has_a_compact_sd_jwt_and_the_first_one_the_key_binding() {
    let (sd_jwt, ed25519, es256) = issue().await;
    let presented = sd_jwt
        .disclose(&[claim_path!["given_name"]])
        .unwrap()
        .sign_key_binding(
            &KeyBinding::new("https://verifier.example.org", "n", now()),
            &es256,
        )
        .await
        .unwrap();

    let first = presented.to_compact(0).unwrap();
    let second = presented.to_compact(1).unwrap();

    assert_eq!(first.jwt().decode().unwrap().alg(), JwsAlgorithm::EdDSA);
    assert_eq!(second.jwt().decode().unwrap().alg(), JwsAlgorithm::ES256);
    assert_eq!(
        first
            .jwt()
            .decode()
            .unwrap()
            .verify(&DefaultVerifier, &ed25519.public_jwk()),
        Ok(())
    );
    assert_eq!(
        second
            .jwt()
            .decode()
            .unwrap()
            .verify(&DefaultVerifier, &es256.public_jwk()),
        Ok(())
    );
    for compact in [&first, &second] {
        assert_eq!(compact.disclosures(), presented.disclosures());
        assert_eq!(compact.process().unwrap(), presented.process().unwrap());
    }
    // The key binding JWT's `sd_hash` is over the first signature: only its compact SD-JWT
    // can carry it.
    assert_eq!(first.key_binding_jwt(), presented.key_binding_jwt());
    assert_eq!(
        first.sd_hash(HashAlgorithm::Sha256),
        presented.sd_hash(HashAlgorithm::Sha256)
    );
    assert_eq!(second.key_binding_jwt(), None);
    assert_ne!(
        second.sd_hash(HashAlgorithm::Sha256),
        presented.sd_hash(HashAlgorithm::Sha256)
    );
}

// ---------------------------------------------------------------------------------------------
// Issuing and presenting
// ---------------------------------------------------------------------------------------------

/// An SD-JWT of four claims, two of them concealed, signed with EdDSA and with ES256.
async fn issue() -> (SdJwtJson, Ed25519Signer, Es256Signer) {
    let ed25519 = Ed25519Signer::rfc8037().with_kid("issuer-key-1");
    let es256 = Es256Signer::rfc7515_a3().with_kid("issuer-key-2");
    let claims = json!({
        "iss": "https://issuer.example.com",
        "given_name": "John",
        "family_name": "Doe",
        "address": {"country": "US"}
    });
    let headers = [
        JwsHeader::for_signer(&ed25519).with_typ("example+sd-jwt"),
        JwsHeader::for_signer(&es256).with_typ("example+sd-jwt"),
    ];
    let sd_jwt = SdJwtBuilder::new(claims.as_object().unwrap().clone())
        .conceal(["given_name"])
        .conceal(["family_name"])
        .sign_json(&[(&headers[0], &ed25519), (&headers[1], &es256)])
        .await
        .unwrap();
    (sd_jwt, ed25519, es256)
}

#[tokio::test]
async fn sign_json_signs_one_payload_once_per_signer() {
    let (sd_jwt, ed25519, es256) = issue().await;

    assert!(!sd_jwt.jws().is_flattened());
    assert_eq!(names(&sd_jwt), ["given_name", "family_name"]);
    assert_eq!(sd_jwt.key_binding_jwt(), None);
    let [first, second] = sd_jwt.signatures() else {
        panic!("two signatures")
    };
    // Each signature has its own `alg` and `kid`, both protected.
    assert_eq!(first.protected_header()["alg"], "EdDSA");
    assert_eq!(first.protected_header()["kid"], "issuer-key-1");
    assert_eq!(second.protected_header()["alg"], "ES256");
    assert_eq!(second.protected_header()["kid"], "issuer-key-2");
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
    // §8.3: the disclosures are in the first unprotected header alone.
    assert_eq!(
        first.unprotected_header().keys().collect::<Vec<_>>(),
        ["disclosures"]
    );
    assert!(second.unprotected_header().is_empty());

    let payload = sd_jwt.payload().unwrap();
    assert_eq!(payload["_sd"].as_array().unwrap().len(), 2);
    assert_eq!(payload["address"], json!({"country": "US"}));
    assert_eq!(sd_jwt.process().unwrap().payload["given_name"], "John");
    assert_eq!(sd_jwt.to_string().parse::<SdJwtJson>().unwrap(), sd_jwt);

    // One signer makes a JWS of one signature, which also has a flattened form.
    let header = JwsHeader::for_signer(&es256);
    let single = SdJwtBuilder::new(
        json!({"iss": "https://issuer.example.com"})
            .as_object()
            .unwrap()
            .clone(),
    )
    .sign_json(&[(&header, &es256)])
    .await
    .unwrap();
    assert!(!single.jws().is_flattened());
    let flattened = single.clone().into_flattened().unwrap();
    assert!(flattened.jws().is_flattened());
    assert_eq!(flattened.clone().into_general(), single);
    assert!(matches!(
        sd_jwt.clone().into_flattened(),
        Err(SdJwtError::Jws(JwsError::TooManySignatures {
            count: 2,
            max: 1
        }))
    ));
}

#[tokio::test]
async fn sign_json_refuses_headers_that_do_not_fit() {
    let es256 = Es256Signer::rfc7515_a3();
    let claims = || SdJwtBuilder::new(json!({"a": 1}).as_object().unwrap().clone());

    assert!(matches!(
        claims().sign_json(&[]).await,
        Err(SdJwtError::Jws(JwsError::InvalidJsonSerialization { .. }))
    ));
    let eddsa = JwsHeader::new(JwsAlgorithm::EdDSA);
    assert!(matches!(
        claims().sign_json(&[(&eddsa, &es256)]).await,
        Err(SdJwtError::Jws(JwsError::AlgorithmMismatch { .. }))
    ));
    let mut header = JwsHeader::new(JwsAlgorithm::ES256);
    header
        .additional
        .insert("disclosures".to_owned(), json!([]));
    assert!(matches!(
        claims().sign_json(&[(&header, &es256)]).await,
        Err(SdJwtError::Format(reason)) if reason.contains("`disclosures` in the protected header")
    ));
}

/// A signer that counts how often it is asked to sign.
struct Counting<S>(S, AtomicUsize);

#[async_trait::async_trait]
impl<S: Signer> Signer for Counting<S> {
    fn alg(&self) -> JwsAlgorithm {
        self.0.alg()
    }

    fn kid(&self) -> Option<&str> {
        self.0.kid()
    }

    async fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignError> {
        self.1.fetch_add(1, Ordering::Relaxed);
        self.0.sign(signing_input).await
    }
}

#[tokio::test]
async fn sign_json_checks_every_header_before_the_first_signature_is_made() {
    let first = Counting(Ed25519Signer::rfc8037(), AtomicUsize::new(0));
    let es256 = Es256Signer::rfc7515_a3();
    let claims = || SdJwtBuilder::new(json!({"a": 1}).as_object().unwrap().clone());
    let eddsa = JwsHeader::new(JwsAlgorithm::EdDSA)
        .with_typ("example+sd-jwt")
        .with_kid("issuer-key-1");
    let second = JwsHeader::new(JwsAlgorithm::ES256)
        .with_typ("example+sd-jwt")
        .with_kid("issuer-key-2");
    let with = |change: &dyn Fn(&mut JwsHeader)| {
        let mut header = second.clone();
        change(&mut header);
        header
    };

    // The headers a validator accepts.
    claims()
        .sign_json(&[(&eddsa, &first), (&second, &es256)])
        .await
        .unwrap();
    assert_eq!(first.1.swap(0, Ordering::Relaxed), 1);

    // The second header is refused each time, and the first signer has signed nothing.
    for (header, expected) in [
        (
            with(&|header| header.typ = None),
            "the headers of signatures 0 and 1 differ in `typ`",
        ),
        (
            with(&|header| header.typ = Some("jwt".to_owned())),
            "the headers of signatures 0 and 1 differ in `typ`",
        ),
        (
            with(&|header| header.kid = None),
            "the header of signature 1 names no key",
        ),
        (
            with(&|header| header.kid = Some("issuer-key-1".to_owned())),
            "the headers of signatures 0 and 1 name the same key",
        ),
        // `typ` is compared as it is written, from a field or from `additional`.
        (
            with(&|header| {
                header.typ = None;
                header.additional.insert("typ".to_owned(), json!("jwt"));
            }),
            "the headers of signatures 0 and 1 differ in `typ`",
        ),
        // Without a `kid`, a parameter names a key only as a validator reads it.
        (
            with(&|header| {
                header.kid = None;
                header.additional.insert("x5c".to_owned(), json!([]));
            }),
            "the header of signature 1 names no key",
        ),
        (
            with(&|header| {
                header.kid = None;
                header.additional.insert("jku".to_owned(), Value::Null);
            }),
            "the header of signature 1 names no key",
        ),
        (
            with(&|header| {
                header
                    .additional
                    .insert("kb_jwt".to_owned(), json!("a.b.c"));
            }),
            "`kb_jwt` in the protected header of signature 1",
        ),
    ] {
        let error = claims()
            .sign_json(&[(&eddsa, &first), (&header, &es256)])
            .await
            .unwrap_err();
        assert!(
            matches!(&error, SdJwtError::Format(reason) if reason.contains(expected)),
            "{expected}: {error:?}"
        );
        assert_eq!(first.1.load(Ordering::Relaxed), 0, "{expected}");
    }
    // What the JWS encoder refuses: a critical header parameter, which no validator of this
    // crate would accept, and an `alg` that is not the signer's.
    let critical = with(&|header| {
        header.crit = Some(vec!["exp".to_owned()]);
        header.additional.insert("exp".to_owned(), json!(1));
    });
    assert!(matches!(
        claims()
            .sign_json(&[(&eddsa, &first), (&critical, &es256)])
            .await,
        Err(SdJwtError::Jws(JwsError::UnsupportedCritical(_)))
    ));
    let mismatched = with(&|header| header.alg = JwsAlgorithm::EdDSA);
    assert!(matches!(
        claims()
            .sign_json(&[(&eddsa, &first), (&mismatched, &es256)])
            .await,
        Err(SdJwtError::Jws(JwsError::AlgorithmMismatch { .. }))
    ));
    assert_eq!(first.1.load(Ordering::Relaxed), 0);

    // One signer may leave its key unnamed, as in the compact serialization: there the
    // header of the single signature is the caller's to choose.
    let unnamed = JwsHeader::new(JwsAlgorithm::EdDSA);
    claims().sign_json(&[(&unnamed, &first)]).await.unwrap();
}

/// The headers of `sign_json` name their keys as a validator reads them: a `kid` or `jwk`
/// under `additional` is the field, a `jwk` is the key whatever else it says, and an `x5c` or
/// `jku` that makes no key reference names none.
#[tokio::test]
async fn sign_json_compares_the_keys_headers_name_as_a_validator_reads_them() {
    let eddsa_signer = Counting(Ed25519Signer::rfc8037(), AtomicUsize::new(0));
    let es256_signer = Es256Signer::rfc7515_a3();
    let sign = |headers: [JwsHeader; 2]| {
        let (eddsa_signer, es256_signer) = (&eddsa_signer, &es256_signer);
        async move {
            SdJwtBuilder::new(json!({"a": 1}).as_object().unwrap().clone())
                .sign_json(&[(&headers[0], eddsa_signer), (&headers[1], es256_signer)])
                .await
        }
    };
    let header = |alg: JwsAlgorithm, members: Value| {
        let mut header = JwsHeader::new(alg);
        for (name, value) in members.as_object().unwrap() {
            header.additional.insert(name.clone(), value.clone());
        }
        header
    };
    let (eddsa, es256) = (JwsAlgorithm::EdDSA, JwsAlgorithm::ES256);
    let ed25519 = serde_json::to_value(Ed25519Signer::rfc8037().public_jwk()).unwrap();
    let p256 = serde_json::to_value(es256_signer.public_jwk()).unwrap();
    let with_kid = |jwk: &Value, kid: &str| {
        let mut jwk = jwk.clone();
        jwk["kid"] = json!(kid);
        jwk
    };

    // Each names its own key.
    for headers in [
        // `kid`s under `additional`.
        [
            header(eddsa, json!({"kid": "issuer-key-1"})),
            header(es256, json!({"kid": "issuer-key-2"})),
        ],
        // An `x5c` that is no chain beside a `kid`.
        [
            header(eddsa, json!({"kid": "did:example:issuer#1", "x5c": []})),
            header(es256, json!({"kid": "did:example:issuer#2", "x5c": []})),
        ],
        // A `jku` that is no URL beside a `jwk`.
        [
            header(eddsa, json!({"jwk": ed25519, "jku": null})),
            header(es256, json!({"jwk": p256, "jku": null})),
        ],
    ] {
        sign(headers).await.unwrap();
    }
    assert_eq!(eddsa_signer.1.swap(0, Ordering::Relaxed), 3);

    // Both name one key.
    for headers in [
        // One key, by two JWKs that differ in their own `kid`.
        [
            header(eddsa, json!({"jwk": with_kid(&ed25519, "a")})),
            header(es256, json!({"jwk": with_kid(&ed25519, "b")})),
        ],
        // One key under `additional`, beside two `kid`s.
        [
            header(eddsa, json!({"jwk": ed25519})).with_kid("issuer-key-1"),
            header(es256, json!({"jwk": ed25519})).with_kid("issuer-key-2"),
        ],
    ] {
        let error = sign(headers).await.unwrap_err();
        assert!(
            matches!(&error, SdJwtError::Format(reason) if reason.contains("name the same key")),
            "{error:?}"
        );
    }
    assert_eq!(eddsa_signer.1.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn sign_json_refuses_too_many_signers_and_a_disclosure_twice_before_it_signs() {
    let first = Counting(Ed25519Signer::rfc8037(), AtomicUsize::new(0));
    let claims = || SdJwtBuilder::new(json!({"a": 1}).as_object().unwrap().clone());
    let eddsa = JwsHeader::new(JwsAlgorithm::EdDSA).with_kid("issuer-key-1");

    // More signers than a JWS carries, before their headers are compared: these nine name
    // one key.
    let nine = vec![(&eddsa, &first as &dyn Signer); 9];
    assert!(matches!(
        claims().sign_json(&nine).await,
        Err(SdJwtError::Jws(JwsError::TooManySignatures {
            count: 9,
            max: 8
        }))
    ));
    // Two equal array elements concealed with one salt make one disclosure twice, which a
    // parser refuses.
    let twice = SdJwtBuilder::new(json!({"a": [1, 1]}).as_object().unwrap().clone())
        .conceal(claim_path!["a", 0])
        .conceal(claim_path!["a", 1])
        .with_salt_generator(|| "c2FsdA".to_owned());
    assert!(matches!(
        twice.sign_json(&[(&eddsa, &first)]).await,
        Err(SdJwtError::DuplicateDisclosure(_))
    ));
    assert_eq!(first.1.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn a_compact_sd_jwt_with_a_disclosure_twice_does_not_convert() {
    let (sd_jwt, _, _) = issue().await;
    let compact = sd_jwt.to_compact(0).unwrap();
    let disclosure = compact.disclosures()[0].clone();
    let twice = SdJwt::new(compact.jwt().clone(), vec![disclosure.clone(), disclosure]);
    assert!(matches!(
        SdJwtJson::from_compact(&twice),
        Err(SdJwtError::DuplicateDisclosure(_))
    ));
}

#[test]
fn the_claims_a_key_binding_sets_are_not_replaced() {
    let binding = KeyBinding::new("https://verifier.example.org", "1234567890", now())
        .with_claim("aud", "https://other.example.org")
        .with_claim("iat", 1)
        .with_claim("nonce", "other")
        .with_claim("sd_hash", "other")
        .with_claim("purpose", "age check");
    let claims = binding.claims("fMV05vuMARs3uG0Dg0BYd_7mQR9EGBkRof0cTZyuqXE".to_owned());
    let written = serde_json::to_value(&claims).unwrap();
    assert_eq!(
        written,
        json!({
            "aud": "https://verifier.example.org",
            "iat": now().unix_seconds(),
            "nonce": "1234567890",
            "sd_hash": "fMV05vuMARs3uG0Dg0BYd_7mQR9EGBkRof0cTZyuqXE",
            "purpose": "age check"
        })
    );
}

#[tokio::test]
async fn a_signature_is_removed_and_the_disclosures_stay_in_the_first_header() {
    let (sd_jwt, ed25519, es256) = issue().await;
    let format_error = |result: Result<(), SdJwtError>, expected: &str| {
        assert!(
            matches!(&result, Err(SdJwtError::Format(reason)) if reason == expected),
            "{expected}: {result:?}"
        );
    };

    // The second one.
    let mut first_alone = sd_jwt.clone();
    first_alone.remove_signature(1).unwrap();
    let [signature] = first_alone.signatures() else {
        panic!("one signature")
    };
    assert_eq!(signature.alg(), Some(JwsAlgorithm::EdDSA));
    assert_eq!(first_alone.disclosures(), sd_jwt.disclosures());
    assert_eq!(
        signature
            .decode()
            .unwrap()
            .verify(&DefaultVerifier, &ed25519.public_jwk()),
        Ok(())
    );
    // It stays in the general syntax, with what the first unprotected header carried.
    let value: Value = serde_json::to_value(&first_alone).unwrap();
    assert_eq!(
        value["signatures"][0],
        serde_json::to_value(&sd_jwt).unwrap()["signatures"][0]
    );
    assert_eq!(
        first_alone.to_string().parse::<SdJwtJson>().unwrap(),
        first_alone
    );

    // The first one: the disclosures move to the header of the signature that is first now.
    let mut second_alone = sd_jwt.clone();
    second_alone.remove_signature(0).unwrap();
    let [signature] = second_alone.signatures() else {
        panic!("one signature")
    };
    assert_eq!(signature.alg(), Some(JwsAlgorithm::ES256));
    assert_eq!(
        signature.unprotected_header().keys().collect::<Vec<_>>(),
        ["disclosures"]
    );
    assert_eq!(second_alone.disclosures(), sd_jwt.disclosures());
    assert_eq!(second_alone.process().unwrap(), sd_jwt.process().unwrap());
    assert_eq!(
        signature
            .decode()
            .unwrap()
            .verify(&DefaultVerifier, &es256.public_jwk()),
        Ok(())
    );
    assert_eq!(
        second_alone.to_compact(0).unwrap(),
        sd_jwt.to_compact(1).unwrap()
    );
    assert_eq!(
        second_alone.to_string().parse::<SdJwtJson>().unwrap(),
        second_alone
    );

    // Not the only one, not one that is not there, and not the first one from under a key
    // binding JWT; a refused call changes nothing.
    for mut sd_jwt in [first_alone.clone(), second_alone.clone()] {
        let before = sd_jwt.clone();
        format_error(
            sd_jwt.remove_signature(0),
            "the only signature of a JWS cannot be removed",
        );
        format_error(sd_jwt.remove_signature(1), "no signature at index 1");
        assert_eq!(sd_jwt, before);
    }
    let mut bound = sd_jwt
        .clone()
        .sign_key_binding(&KeyBinding::new("aud", "nonce", now()), &es256)
        .await
        .unwrap();
    let before = bound.clone();
    format_error(
        bound.remove_signature(0),
        "the key binding JWT covers the first signature, which cannot be removed from under it",
    );
    format_error(bound.remove_signature(2), "no signature at index 2");
    assert_eq!(bound, before);
    bound.remove_signature(1).unwrap();
    assert_eq!(bound.key_binding_jwt(), before.key_binding_jwt());
    assert_eq!(
        bound.sd_hash(HashAlgorithm::Sha256),
        before.sd_hash(HashAlgorithm::Sha256)
    );
}

#[test]
fn a_member_that_is_not_understood_is_ignored_and_not_written_back() {
    let json = changed(RFC9901_8_3, "", |jws| {
        jws["extension"] = json!({"a": [1, 2, {"b": null}]});
        jws["signatures"][1]["extension"] = json!(true);
    });

    let sd_jwt = SdJwtJson::parse(&json).unwrap();

    // RFC 7515 §7.2.1: "Additional members can be present in both the JSON objects defined
    // above; if not understood by implementations encountering them, they MUST be ignored."
    assert_eq!(sd_jwt, SdJwtJson::parse(RFC9901_8_3).unwrap());
    let written = serde_json::to_value(&sd_jwt).unwrap();
    assert_eq!(written, serde_json::from_str::<Value>(RFC9901_8_3).unwrap());
    assert_eq!(
        serde_json::from_str::<Value>(&sd_jwt.to_string()).unwrap(),
        written
    );
    // Serialized into another document, it is the same object.
    assert_eq!(
        serde_json::to_value(json!({ "credential": sd_jwt })).unwrap(),
        json!({ "credential": written })
    );
    // The rule on member names holds for what is not understood too.
    let twice = json.replacen(r#""extension":{"a""#, r#""extension":{"a":0,"a""#, 1);
    assert_ne!(twice, json);
    assert!(matches!(
        SdJwtJson::parse(&twice),
        Err(SdJwtError::Jws(JwsError::InvalidJsonSerialization { .. }))
    ));
}

#[tokio::test]
async fn selecting_disclosures_keeps_every_signature_and_drops_the_key_binding() {
    let (sd_jwt, _, es256) = issue().await;
    let bound = sd_jwt
        .clone()
        .sign_key_binding(&KeyBinding::new("aud", "nonce", now()), &es256)
        .await
        .unwrap();

    let selected = bound
        .select(|disclosure| disclosure.name() == Some("family_name"))
        .unwrap();
    let disclosed = bound.disclose(&[claim_path!["given_name"]]).unwrap();
    let nothing = bound.select(|_| false).unwrap();

    assert_eq!(names(&selected), ["family_name"]);
    assert_eq!(names(&disclosed), ["given_name"]);
    assert!(nothing.disclosures().is_empty());
    for presentation in [&selected, &disclosed, &nothing] {
        assert_eq!(presentation.key_binding_jwt(), None);
        assert_eq!(presentation.signatures().len(), 2);
        // The signatures are untouched: no unprotected header is signed.
        for (signature, issued) in presentation.signatures().iter().zip(sd_jwt.signatures()) {
            assert_eq!(signature.protected(), issued.protected());
            assert_eq!(signature.signature(), issued.signature());
        }
        assert_eq!(
            presentation.to_string().parse::<SdJwtJson>().unwrap(),
            *presentation
        );
    }
    assert_eq!(
        disclosed.process().unwrap().payload.get("family_name"),
        None
    );
    assert_eq!(disclosed.process().unwrap().payload["given_name"], "John");
    // Without a disclosure, `disclosures` is an empty array (RFC 9901 §8.1) and not left out.
    let value: Value = serde_json::from_str(&nothing.to_string()).unwrap();
    assert_eq!(value["signatures"][0]["header"], json!({"disclosures": []}));
    assert!(value["signatures"][1].get("header").is_none());

    assert!(matches!(
        bound.disclose(&[claim_path!["address"]]),
        Err(SdJwtError::NoSuchClaim(_))
    ));
}

#[tokio::test]
async fn key_binding_is_signed_over_the_first_signature_and_the_disclosures() {
    let (sd_jwt, _, es256) = issue().await;
    let presented = sd_jwt.disclose(&[claim_path!["given_name"]]).unwrap();

    let bound = presented
        .clone()
        .sign_key_binding(
            &KeyBinding::new("https://verifier.example.org", "1234567890", now()),
            &es256,
        )
        .await
        .unwrap();

    let kb_jwt = bound.key_binding_jwt().unwrap().decode().unwrap();
    assert_eq!(kb_jwt.header().typ.as_deref(), Some("kb+jwt"));
    assert_eq!(kb_jwt.verify(&DefaultVerifier, &es256.public_jwk()), Ok(()));
    let claims: JwtClaims = kb_jwt.claims().unwrap();
    let sd_hash = claims.additional["sd_hash"].as_str().unwrap();
    assert_eq!(sd_hash, bound.sd_hash(HashAlgorithm::Sha256));
    assert_eq!(claims.additional["nonce"], "1234567890");
    // The key binding JWT is in the first unprotected header (§8.3) and not part of what it
    // covers.
    assert_eq!(
        bound.signatures()[0].unprotected_header()["kb_jwt"],
        kb_jwt.as_str()
    );
    assert!(
        !bound.signatures()[1]
            .unprotected_header()
            .contains_key("kb_jwt")
    );
    assert_eq!(sd_hash, presented.sd_hash(HashAlgorithm::Sha256));
    assert_eq!(bound.clone().without_key_binding(), presented);
    assert_eq!(bound.to_string().parse::<SdJwtJson>().unwrap(), bound);

    // Another selection, and the signatures in another order, have another `sd_hash`.
    assert_ne!(sd_hash, sd_jwt.sd_hash(HashAlgorithm::Sha256));
    let swapped = changed(&presented.to_string(), "/signatures", |signatures| {
        let disclosures = signatures[0]["header"].take();
        signatures.as_array_mut().unwrap().swap(0, 1);
        signatures[0]["header"] = disclosures;
        signatures[1].as_object_mut().unwrap().remove("header");
    });
    let swapped = SdJwtJson::parse(&swapped).unwrap();
    assert_eq!(swapped.disclosures(), presented.disclosures());
    assert_ne!(sd_hash, swapped.sd_hash(HashAlgorithm::Sha256));
    // The second signature is not covered: without it the `sd_hash` is the same.
    let alone = changed(&presented.to_string(), "/signatures", |signatures| {
        signatures.as_array_mut().unwrap().pop();
    });
    assert_eq!(
        sd_hash,
        SdJwtJson::parse(&alone)
            .unwrap()
            .sd_hash(HashAlgorithm::Sha256)
    );

    // Signing again replaces the key binding JWT.
    let again = bound
        .clone()
        .sign_key_binding(&KeyBinding::new("other", "other", now()), &es256)
        .await
        .unwrap();
    assert_ne!(again.key_binding_jwt(), bound.key_binding_jwt());
    assert_eq!(again.without_key_binding(), presented);
}

#[tokio::test]
async fn a_signature_in_an_unknown_algorithm_does_not_stop_processing() {
    let (sd_jwt, _, _) = issue().await;
    let unknown = encode(br#"{"alg":"SLH-DSA-SHA2-128s","typ":"example+sd-jwt"}"#);
    let json = changed(&sd_jwt.to_string(), "/signatures/0", |signature| {
        signature["protected"] = json!(unknown);
    });

    let sd_jwt = SdJwtJson::parse(&json).unwrap();

    assert_eq!(sd_jwt.signatures()[0].alg(), None);
    assert_eq!(sd_jwt.process().unwrap().payload["family_name"], "Doe");
    assert_eq!(
        names(&sd_jwt.disclose(&[claim_path!["given_name"]]).unwrap()),
        ["given_name"]
    );
    assert!(matches!(
        sd_jwt.to_compact(0),
        Err(SdJwtError::Jws(JwsError::UnsupportedAlgorithm(alg))) if alg == "SLH-DSA-SHA2-128s"
    ));
    sd_jwt.to_compact(1).unwrap();
}
