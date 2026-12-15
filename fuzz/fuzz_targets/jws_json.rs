//! JWS JSON Serialization and the SD-JWT in it (RFC 7515 §7.2, RFC 9901 §8): arbitrary
//! documents never panic, parse exactly what they print in both syntaxes, never carry more
//! signatures than the bound, and give for each signature the compact JWS and the compact
//! SD-JWT of the same header, payload, signature and disclosures.
//!
//! The input is a JWS in the general or the flattened JWS JSON Serialization.
#![no_main]

use std::sync::LazyLock;

use identity_kit::jose::{CompactJws, DefaultVerifier, JsonJws, Jwk};
use identity_kit::sd_jwt_vc::{HashAlgorithm, SdJwt, SdJwtJson};
use libfuzzer_sys::fuzz_target;

/// The P-256 keys of RFC 7515 Appendix A.3 and RFC 9901 Appendix A.5.
static KEYS: LazyLock<[Jwk; 2]> = LazyLock::new(|| {
    [
        serde_json::from_str(
            r#"{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}"#,
        )
        .expect("a valid JWK"),
        serde_json::from_str(
            r#"{"kty":"EC","crv":"P-256","x":"b28d4MwZMjw8-00CG4xfnn9SLMVMM19SlqZpVb_uNtQ","y":"Xv5zWwuoaTgdS6hV43yI6gBwTnjukmFQQnJ_kCxzqk8"}"#,
        )
        .expect("a valid JWK"),
    ]
});

fn exercise_jws(jws: &JsonJws) {
    let count = jws.signatures().len();
    assert!((1..=JsonJws::MAX_SIGNATURES).contains(&count));
    assert!(!jws.is_flattened() || count == 1);

    let text = jws.to_string();
    assert_eq!(JsonJws::parse(&text).ok().as_ref(), Some(jws));
    let general = jws.clone().into_general();
    assert!(!general.is_flattened());
    assert_eq!(general.signatures(), jws.signatures());
    assert_eq!(JsonJws::parse(&general.to_string()).ok(), Some(general));
    match jws.clone().into_flattened() {
        Ok(flattened) => {
            assert_eq!(count, 1);
            assert_eq!(flattened.signatures(), jws.signatures());
            assert_eq!(JsonJws::parse(&flattened.to_string()).ok(), Some(flattened));
        }
        Err(_) => assert!(count > 1),
    }

    for signature in jws.signatures() {
        // `alg` is integrity protected, and no parameter stands in both headers.
        assert!(signature.protected_header().contains_key("alg"));
        for name in signature.unprotected_header().keys() {
            assert!(!signature.protected_header().contains_key(name));
            assert!(name != "crit" && name != "b64");
        }
        let compact = signature.to_compact();
        assert!(compact.as_bytes().starts_with(&signature.signing_input()));
        assert_eq!(compact.matches('.').count(), 2);
        let _ = signature.alg_name();
        let _ = signature.kid();
        let _ = signature.header();
        // What decodes is the compact JWS of this signature, in an algorithm this crate knows.
        let Ok(decoded) = signature.decode() else {
            continue;
        };
        assert_eq!(decoded.as_str(), compact);
        assert_eq!(Some(decoded.alg()), signature.alg());
        assert_eq!(decoded.payload(), jws.payload());
        assert_eq!(decoded.signature(), signature.signature());
        assert!(CompactJws::decode(&compact).is_ok());
        let flattened = JsonJws::from_compact(&decoded).expect("a decoded signature converts");
        assert_eq!(flattened.signatures()[0].to_compact(), compact);
        for key in KEYS.iter() {
            // Verification never panics; it succeeds only for a genuine signature, which the
            // input carries when it is a specification vector.
            let _ = decoded.verify(&DefaultVerifier, key);
        }
    }
}

fn exercise_sd_jwt(sd_jwt: &SdJwtJson) {
    let text = sd_jwt.to_string();
    assert_eq!(SdJwtJson::parse(&text).ok().as_ref(), Some(sd_jwt));
    assert_eq!(
        SdJwtJson::from_jws(sd_jwt.jws().clone()).ok().as_ref(),
        Some(sd_jwt)
    );
    // `disclosures` and `kb_jwt` stand in the first unprotected header and nowhere else.
    for (index, signature) in sd_jwt.signatures().iter().enumerate() {
        for name in [SdJwtJson::DISCLOSURES, SdJwtJson::KB_JWT] {
            assert!(!signature.protected_header().contains_key(name));
            assert!(index == 0 || !signature.unprotected_header().contains_key(name));
        }
    }
    let bare = sd_jwt.to_string_without_key_binding();
    assert!(bare.starts_with(&sd_jwt.signatures()[0].to_compact()));
    assert_eq!(bare.matches('~').count(), sd_jwt.disclosures().len() + 1);
    let _ = sd_jwt.payload();
    let _ = sd_jwt.hash_algorithm();
    let without = sd_jwt.clone().without_key_binding();
    assert!(without.key_binding_jwt().is_none());
    assert_eq!(without.disclosures(), sd_jwt.disclosures());
    let _ = sd_jwt.clone().into_general();
    let _ = sd_jwt.clone().into_flattened();

    let processed = sd_jwt.process();
    for index in 0..sd_jwt.signatures().len() {
        // The compact SD-JWT of a signature has the same disclosures and processes the same;
        // that of the first is what the key binding JWT covers.
        let Ok(compact) = sd_jwt.to_compact(index) else {
            continue;
        };
        assert_eq!(compact.disclosures(), sd_jwt.disclosures());
        assert_eq!(SdJwt::parse(&compact.to_string()).ok().as_ref(), Some(&compact));
        assert_eq!(compact.process().ok(), processed.as_ref().ok().cloned());
        if index == 0 {
            assert_eq!(compact.key_binding_jwt(), sd_jwt.key_binding_jwt());
            assert_eq!(compact.to_string_without_key_binding(), bare);
            assert_eq!(
                compact.sd_hash(HashAlgorithm::Sha256),
                sd_jwt.sd_hash(HashAlgorithm::Sha256)
            );
            let flattened = SdJwtJson::from_compact(&compact).expect("a compact SD-JWT converts");
            assert!(flattened.jws().is_flattened());
            assert_eq!(flattened.to_compact(0).ok(), Some(compact));
        } else {
            assert!(compact.key_binding_jwt().is_none());
        }
    }

    let Ok(processed) = processed else {
        return;
    };
    let all = sd_jwt
        .select(|_| true)
        .expect("selecting everything processes");
    assert_eq!(all.process().ok().as_ref(), Some(&processed));
    assert_eq!(all.signatures().len(), sd_jwt.signatures().len());
    assert!(all.key_binding_jwt().is_none());
    let none = sd_jwt
        .select(|_| false)
        .expect("selecting nothing processes");
    assert!(none.disclosures().is_empty());
    assert!(
        !none.signatures()[0]
            .unprotected_header()
            .contains_key(SdJwtJson::DISCLOSURES)
    );
    let hidden = none
        .process()
        .expect("an SD-JWT without disclosures processes");
    assert_eq!(hidden.disclosed_paths().count(), 0);
    let paths: Vec<_> = processed.disclosed_paths().cloned().collect();
    let disclosed = sd_jwt.disclose(&paths).expect("disclosing every path");
    assert_eq!(disclosed.process().ok().as_ref(), Some(&processed));
}

fuzz_target!(|data: &[u8]| {
    let Ok(input) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(jws) = JsonJws::parse(input) else {
        // What is no JWS is no SD-JWT either.
        assert!(SdJwtJson::parse(input).is_err());
        return;
    };
    exercise_jws(&jws);
    if let Ok(sd_jwt) = SdJwtJson::parse(input) {
        assert_eq!(SdJwtJson::from_jws(jws).ok().as_ref(), Some(&sd_jwt));
        exercise_sd_jwt(&sd_jwt);
    } else {
        assert!(SdJwtJson::from_jws(jws).is_err());
    }
});
