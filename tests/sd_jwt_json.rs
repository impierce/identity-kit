//! The JWS JSON Serialization of an SD-JWT (RFC 9901 §8): the flattened examples of §8.2 and
//! the general one of §8.3, their signatures verified with the key of RFC 9901 Appendix A.5
//! (which is the key of the first signature of §8.3 only) and their key binding JWTs with the
//! key in `cnf`, and what the parser refuses.
#![cfg(feature = "sd-jwt")]

mod common;

use identity_kit::claim_path;
use identity_kit::jose::{
    DefaultVerifier, JsonJws, JsonSignature, Jwk, JwsAlgorithm, JwsError, JwsHeader,
    VerificationError,
};
use identity_kit::sd_jwt_vc::{
    HashAlgorithm, KeyBinding, SdJwt, SdJwtBuilder, SdJwtError, SdJwtJson,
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
    let header = signature.header().unwrap();
    assert_eq!(header.alg, JwsAlgorithm::ES256);
    assert_eq!(header.typ.as_deref(), Some("example+sd-jwt"));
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
        sd_jwt.to_string_without_key_binding()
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
    assert_eq!(first.kid(), Some("issuer-key-1"));
    assert_eq!(second.kid(), Some("issuer-key-2"));
    assert!(!first.protected_header().contains_key("kid"));
    assert_eq!(
        second.unprotected_header(),
        json!({"kid": "issuer-key-2"}).as_object().unwrap()
    );
    assert_eq!(
        first.header().unwrap().typ.as_deref(),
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
        sd_jwt.to_string_without_key_binding(),
        format!(
            "{}~{}~{}~",
            first.to_compact(),
            sd_jwt.disclosures()[0].as_str(),
            sd_jwt.disclosures()[1].as_str()
        )
    );

    // The compact serialization has no place for the `kid` of an unprotected header.
    for index in [0, 1] {
        let error = sd_jwt.to_compact(index).unwrap_err();
        assert!(
            matches!(&error, SdJwtError::Format(reason) if reason.contains("`kid`")),
            "{error:?}"
        );
    }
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
fn an_empty_disclosures_array_reads_as_none_and_is_not_written_back() {
    let json = changed(RFC9901_8_2_ISSUED, "/header", |header| {
        header["disclosures"] = json!([]);
    });

    let sd_jwt = SdJwtJson::parse(&json).unwrap();

    assert!(sd_jwt.disclosures().is_empty());
    // With nothing left in it, the unprotected header is absent (RFC 7515 §7.2.1).
    let value: Value = serde_json::from_str(&sd_jwt.to_string()).unwrap();
    assert!(value.get("header").is_none());
    assert_eq!(sd_jwt.to_string().parse::<SdJwtJson>().unwrap(), sd_jwt);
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
        assert_eq!(compact.jwt().as_str(), sd_jwt.signatures()[0].to_compact());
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
            assert_eq!(signature.to_compact(), issued.to_compact());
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
    // Without a disclosure or a key binding JWT, the first unprotected header is absent.
    let value: Value = serde_json::from_str(&nothing.to_string()).unwrap();
    assert!(value["signatures"][0].get("header").is_none());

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
