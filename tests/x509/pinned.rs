//! Pinned end-entity certificates (`X509Resolver::with_pinned`, ADR 0015): a party with no CA
//! to trust it through, a Verifier that signs its requests with one self-signed certificate
//! (an `x509_hash` client identifier, OID4VP §5.9.3) or an Issuer whose CA is not published,
//! is trusted by the certificate the application pins.
//!
//! The self-signed leaf is issued with the builder of `x509/rfc9881.rs`, with the key of
//! RFC 7515 Appendix A.3, as no specification publishes one; the leaf under an unpublished CA
//! is that of x509-limbo's `signer.json`.

use identity_kit::jose::{DefaultVerifier, JwtClaims, encode_compact};
use identity_kit::resolver::{JwtValidationError, JwtValidationOptions, JwtValidator};

use super::rfc9881::{DIGITAL_SIGNATURE, Issuer, KEY_ENCIPHERMENT, Key, Subject};
use super::*;

/// `CN=example.com`, self-signed with the key of RFC 7515 Appendix A.3, valid from
/// 2020-01-01T00:00:00Z to 2040-01-01T00:00:00Z, with a critical `keyUsage` of
/// `digitalSignature`.
fn self_signed() -> Vec<u8> {
    Subject::leaf(Key::P256).issued_by(&Issuer::named("example.com", Key::P256))
}

/// The bounds of [`self_signed`]'s validity period.
const NOT_BEFORE: i64 = 1_577_836_800;
const NOT_AFTER: i64 = 2_208_988_800;

/// `der` with its last octet changed: the last octet of the signature, so it still reads as a
/// certificate.
fn one_octet_off(der: &[u8]) -> Vec<u8> {
    let mut changed = der.to_vec();
    *changed.last_mut().unwrap() ^= 0x01;
    changed
}

fn pem(der: &[u8]) -> String {
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        STANDARD.encode(der)
    )
}

/// HAIP refuses a self-signed signer, and so does a resolver that does not pin it. Pinned, it
/// validates without a trust anchor, alone or with whatever the chain carries after it.
#[test]
fn a_pinned_self_signed_leaf_validates() {
    let leaf = self_signed();
    let certificate = X509Certificate::from_der(&leaf).unwrap();
    assert!(certificate.is_self_signed() && !certificate.is_ca());
    let key = Es256Signer::rfc7515_a3().public_jwk();

    let unpinned = X509Resolver::new(Vec::<Vec<u8>>::new()).unwrap();
    assert!(matches!(
        unpinned.validate(std::slice::from_ref(&leaf), DEFAULT_TIME),
        Err(X509Error::SelfSigned)
    ));
    // A trust anchor does not make it one: the leaf is no CA certificate.
    assert!(matches!(
        X509Resolver::new([leaf.clone()]),
        Err(X509Error::TrustAnchorNotCa { index: 0 })
    ));

    let pinned = unpinned.with_pinned([leaf.clone()]).unwrap();
    assert_eq!(pinned.pinned().collect::<Vec<_>>(), [&leaf[..]]);
    assert_eq!(pinned.anchors().count(), 0);
    assert!(format!("{pinned:?}").contains("pinned: 1"));
    for chain in [
        vec![leaf.clone()],
        vec![leaf.clone(), other_anchor()],
        vec![leaf.clone(), leaf.clone()],
    ] {
        assert_eq!(pinned.validate(&chain, DEFAULT_TIME).unwrap(), key);
    }
}

/// A leaf whose CA the application does not know validates when it is pinned, with or
/// without the CA that issued it in the chain.
#[test]
fn a_pinned_leaf_under_an_unknown_ca_validates() {
    let certified = certified();
    let leaf = certified.chain[0].clone();
    let unknown = X509Resolver::new([other_anchor()]).unwrap();
    for chain in [&certified.chain[..1], &certified.chain[..]] {
        assert!(matches!(
            unknown.validate(chain, DEFAULT_TIME),
            Err(X509Error::PathValidation(_))
        ));
    }
    let pinned = unknown.with_pinned([leaf]).unwrap();
    for chain in [&certified.chain[..1], &certified.chain[..]] {
        assert_eq!(pinned.validate(chain, DEFAULT_TIME).unwrap(), certified.key);
    }
}

/// A pinned leaf is still held to its validity period, both ends included, at the validation
/// time; and that time is still one after 1970.
#[test]
fn a_pinned_leaf_is_valid_only_within_its_validity_period() {
    let leaf = self_signed();
    let pinned = X509Resolver::new(Vec::<Vec<u8>>::new())
        .unwrap()
        .with_pinned([leaf.clone()])
        .unwrap();
    let chain = [leaf];
    for valid in [NOT_BEFORE, DEFAULT_TIME, NOT_AFTER] {
        assert!(pinned.validate(&chain, valid).is_ok(), "{valid}");
    }
    for (invalid, cause) in [
        (NOT_BEFORE - 1, "CertNotValidYet"),
        (NOT_AFTER + 1, "CertExpired"),
    ] {
        let error = pinned.validate(&chain, invalid).unwrap_err();
        assert!(
            matches!(&error, X509Error::PathValidation(_)) && error.to_string().contains(cause),
            "{invalid}: {error}"
        );
    }
    assert!(matches!(
        pinned.validate(&chain, -1),
        Err(X509Error::InvalidTime(-1))
    ));
}

/// Only a certificate that may sign a token is pinned: one whose `keyUsage` allows it, with a
/// key a token is verified with, and no CA certificate, which is a trust anchor if anything.
/// One refused refuses them all, and the error names it among those of the call.
#[test]
fn only_a_certificate_that_signs_tokens_is_pinned() {
    let certified = certified();
    let empty = || X509Resolver::new(Vec::<Vec<u8>>::new()).unwrap();
    let pin = |pinned: Vec<Vec<u8>>| empty().with_pinned(pinned);

    // x509-limbo's leaf with `keyCertSign` next to `digitalSignature` (RFC 5280 §4.2.1.3), and
    // a self-signed leaf with only `keyEncipherment`.
    let key_cert_sign = der(&testcase("rfc5280::leaf-ku-keycertsign").peer_certificate);
    let key_encipherment = Subject::leaf(Key::P256)
        .with_key_usage(Some(&[KEY_ENCIPHERMENT]))
        .issued_by(&Issuer::named("example.com", Key::P256));
    for refused in [key_cert_sign, key_encipherment] {
        assert!(matches!(
            pin(vec![self_signed(), refused]),
            Err(X509Error::PinnedKeyUsage { index: 1 })
        ));
    }
    // Without `keyUsage`, or with `digitalSignature`, it may.
    let unrestricted = Subject::leaf(Key::P256)
        .with_key_usage(None)
        .issued_by(&Issuer::named("example.com", Key::P256));
    let signing = Subject::leaf(Key::P256)
        .with_key_usage(Some(&[DIGITAL_SIGNATURE]))
        .issued_by(&Issuer::named("example.com", Key::P256));
    assert_eq!(
        pin(vec![unrestricted, signing]).unwrap().pinned().count(),
        2
    );

    // x509-limbo's leaf with a 1024-bit RSA key.
    let weak_rsa = der(&testcase("webpki::forbidden-weak-rsa-in-leaf").peer_certificate);
    let error = pin(vec![weak_rsa]).unwrap_err();
    assert!(
        matches!(&error, X509Error::PinnedKey { index: 0, source }
            if matches!(**source, X509Error::UnsupportedKey(_))),
        "{error:?}"
    );

    // The root and the intermediate of the chain are CA certificates.
    for (ca, index) in [
        (certified.anchor.clone(), 0),
        (certified.chain[1].clone(), 1),
    ] {
        let mut pinned = vec![self_signed()];
        pinned.insert(index, ca);
        let result = pin(pinned);
        assert!(
            matches!(&result, Err(X509Error::PinnedCa { index: found }) if *found == index),
            "{result:?}"
        );
    }

    assert!(matches!(
        pin(vec![self_signed(), b"not a certificate".to_vec()]),
        Err(X509Error::InvalidCertificate { index: 1, .. })
    ));
}

/// A pin is compared octet for octet: a leaf one octet off every pin is validated against the
/// trust anchors as it is without pins, whatever it fails on there.
#[test]
fn a_leaf_one_octet_off_a_pin_is_not_pinned() {
    let certified = certified();
    let leaf = self_signed();
    let without = X509Resolver::new([certified.anchor.clone()]).unwrap();
    let with = without
        .clone()
        .with_pinned([leaf.clone(), certified.chain[0].clone()])
        .unwrap();

    let mut chain = certified.chain.clone();
    chain[0] = one_octet_off(&chain[0]);
    for chain in [vec![one_octet_off(&leaf)], chain] {
        let (with, without) = (
            with.validate(&chain, DEFAULT_TIME).unwrap_err(),
            without.validate(&chain, DEFAULT_TIME).unwrap_err(),
        );
        assert!(matches!(with, X509Error::PathValidation(_)), "{with}");
        assert_eq!(with.to_string(), without.to_string());
    }
}

/// Trust anchors and pins are combined: a chain validates under the anchors or by a pinned
/// leaf, each with its own issuer path. A resolver without pins behaves as it did.
#[tokio::test]
async fn trust_anchors_and_pins_combine() {
    let certified = certified();
    let leaf = self_signed();
    let anchored = X509Resolver::new([certified.anchor.clone()]).unwrap();
    assert_eq!(anchored.pinned().count(), 0);
    assert!(format!("{anchored:?}").contains("pinned: 0"));
    let both = anchored.clone().with_pinned_pem(&pem(&leaf)).unwrap();
    assert_eq!(both.pinned().collect::<Vec<_>>(), [&leaf[..]]);

    let by_anchor = KeyReference::X509Chain(certified.chain.clone());
    let by_pin = KeyReference::X509Chain(vec![leaf.clone()]);
    for resolver in [&anchored, &both] {
        let answer = resolver
            .resolve_key_and_path_at(&by_anchor, KeyRole::Issuer, DEFAULT_TIME)
            .await
            .unwrap();
        assert_eq!(answer.key(), &certified.key);
        assert_eq!(answer.issuer_path().unwrap().anchor(), certified.anchor);
    }
    assert!(
        anchored
            .resolve_key_and_path_at(&by_pin, KeyRole::Issuer, DEFAULT_TIME)
            .await
            .is_err()
    );
    // The pinned leaf is its own trust anchor, with no CA between.
    let answer = both
        .resolve_key_and_path_at(&by_pin, KeyRole::Issuer, DEFAULT_TIME)
        .await
        .unwrap();
    assert_eq!(answer.key(), &Es256Signer::rfc7515_a3().public_jwk());
    let path = answer.issuer_path().unwrap();
    assert_eq!(path.anchor(), leaf);
    assert!(path.intermediates().is_empty());
    assert_eq!(
        both.resolve_key_at(&by_pin, KeyRole::Issuer, DEFAULT_TIME)
            .await
            .unwrap(),
        Es256Signer::rfc7515_a3().public_jwk()
    );

    // Pins accumulate, from DER and from PEM.
    let bundle = format!("{}{}", pem(&leaf), pem(&certified.chain[0]));
    let more = both.with_pinned_pem(&bundle).unwrap();
    assert_eq!(more.pinned().count(), 3);
    for no_certificate in ["", "not PEM"] {
        assert!(matches!(
            anchored.clone().with_pinned_pem(no_certificate),
            Err(X509Error::InvalidPem(_))
        ));
    }
}

/// A pinned leaf still has a chain of at most `MAX_CHAIN_LENGTH` certificates, each of which
/// reads as one.
#[test]
fn a_pinned_leaf_comes_in_a_chain_like_any_other() {
    let leaf = self_signed();
    let pinned = X509Resolver::new(Vec::<Vec<u8>>::new())
        .unwrap()
        .with_pinned([leaf.clone()])
        .unwrap();
    let mut long = vec![leaf.clone(); X509Resolver::MAX_CHAIN_LENGTH];
    assert!(pinned.validate(&long, DEFAULT_TIME).is_ok());
    long.push(leaf.clone());
    assert!(matches!(
        pinned.validate(&long, DEFAULT_TIME),
        Err(X509Error::ChainTooLong { length: 11, .. })
    ));
    assert!(matches!(
        pinned.validate(&[leaf, b"not a certificate".to_vec()], DEFAULT_TIME),
        Err(X509Error::InvalidCertificate { index: 1, .. })
    ));
}

/// A request object signed with a self-signed certificate, as a Verifier with an `x509_hash`
/// client identifier signs one (OID4VP §5.9.3): its `x5c` holds the certificate, whose
/// SHA-256 hash is the client identifier. The Wallet validates it when it pins the
/// certificate; the hash identifies the certificate, but does not make it trusted.
#[tokio::test]
async fn a_request_signed_with_a_pinned_self_signed_certificate_validates() {
    let leaf = self_signed();
    let client_id = format!(
        "x509_hash:{}",
        X509Certificate::from_der(&leaf)
            .unwrap()
            .sha256_thumbprint()
    );
    let signer = CertifiedSigner::new(Es256Signer::rfc7515_a3(), vec![leaf.clone()]);
    let mut claims = JwtClaims::new();
    claims.exp = Some(DEFAULT_TIME + 600);
    let header = JwsHeader::for_signer(&signer).with_typ("oauth-authz-req+jwt");
    let payload = serde_json::to_vec(&claims).unwrap();
    let request = encode_compact(&header, &payload, &signer).await.unwrap();
    let options = JwtValidationOptions::new().at(DEFAULT_TIME);

    let unpinned = JwtValidator::new(
        X509Resolver::new(Vec::<Vec<u8>>::new()).unwrap(),
        DefaultVerifier,
    );
    assert!(matches!(
        unpinned.validate(&request, &options).await,
        Err(JwtValidationError::KeyResolution { .. })
    ));

    let pinned = JwtValidator::new(
        X509Resolver::new(Vec::<Vec<u8>>::new())
            .unwrap()
            .with_pinned([leaf])
            .unwrap(),
        DefaultVerifier,
    );
    let validated = pinned.validate(&request, &options).await.unwrap();
    assert_eq!(validated.key, Es256Signer::rfc7515_a3().public_jwk());
    let KeyReference::X509Chain(chain) = &validated.key_reference else {
        panic!("{:?}", validated.key_reference);
    };
    let certificate = X509Certificate::from_der(&chain[0]).unwrap();
    assert_eq!(
        format!("x509_hash:{}", certificate.sha256_thumbprint()),
        client_id
    );
}
