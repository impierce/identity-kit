//! `X509Resolver`: the key of an `x5c` certificate chain, validated against trust anchors, and
//! `X509Certificate`, what a certificate says about its subject.

use core::fmt;
use core::time::Duration;
use std::collections::BTreeSet;
use std::error::Error;
use std::time::{SystemTime, UNIX_EPOCH};

use rustls_pki_types::pem::PemObject as _;
#[cfg(feature = "ml-dsa")]
use rustls_pki_types::{AlgorithmIdentifier, InvalidSignature};
use rustls_pki_types::{CertificateDer, SignatureVerificationAlgorithm, TrustAnchor, UnixTime};
use sha2::{Digest as _, Sha256};
use webpki::{EndEntityCert, ExtendedKeyUsageValidator, KeyPurposeIdIter};
use x509_cert::Certificate;
use x509_cert::der::asn1::{AnyRef, BitStringRef};
use x509_cert::der::oid::AssociatedOid as _;
use x509_cert::der::{Decode as _, Encode as _, Reader as _, Tag};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAltName,
    SubjectKeyIdentifier,
};
use x509_cert::spki::SubjectPublicKeyInfoRef;

use super::{IssuerPath, KeyReference, KeyResolutionError, KeyResolver, KeyRole, ResolvedKey};
#[cfg(feature = "ml-dsa")]
use crate::jose::KeyType;
#[cfg(feature = "ml-dsa")]
use crate::jose::ml_dsa::{self, ParameterSet};
use crate::jose::{Jwk, base64url};

/// `id-ecPublicKey` (RFC 5480 §2.1.1).
const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
/// `secp256r1`, the curve P-256 (RFC 5480 §2.1.1.1).
const SECP256R1: &str = "1.2.840.10045.3.1.7";
/// `secp384r1`, the curve P-384.
const SECP384R1: &str = "1.3.132.0.34";
/// `secp256k1`.
#[cfg(feature = "secp256k1")]
const SECP256K1: &str = "1.3.132.0.10";
/// `id-Ed25519` (RFC 8410 §3).
const ED25519: &str = "1.3.101.112";
/// `rsaEncryption` (RFC 8017 Appendix A.1).
const RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
/// The shortest RSA modulus accepted, as for signatures (RFC 7518 §3.3).
const MIN_RSA_BITS: usize = 2048;
/// `id-ml-dsa-44`, `id-ml-dsa-65` and `id-ml-dsa-87` (RFC 9881 §2): an ML-DSA public key, and
/// an ML-DSA signature.
const ML_DSA: [&str; 3] = [
    "2.16.840.1.101.3.4.3.17",
    "2.16.840.1.101.3.4.3.18",
    "2.16.840.1.101.3.4.3.19",
];

/// Resolves a [`KeyReference::X509Chain`], the `x5c` header of a token (RFC 7515 §4.1.6), to
/// the public key of its first certificate once the chain validates against a trust anchor;
/// every other reference is [`Unsupported`](KeyResolutionError::Unsupported).
///
/// This is the *Inline X.509 Certificates* mechanism of SD-JWT VC §3.5, which the OpenID4VC
/// High Assurance Interoperability Profile (HAIP) 1.0 mandates for SD-JWT VCs (§6.1.1), for
/// Status List Tokens (§6.1) and for the signed requests, metadata and attestations of
/// OID4VCI and OID4VP.
///
/// # What is checked
///
/// The application supplies the trust anchors; the crate ships none, and a certificate is
/// never trusted because the token carries it. For a chain `[leaf, intermediate…]` whose
/// leaf is not [pinned](#pinned-certificates):
///
/// 1. The chain has at least one and at most [`MAX_CHAIN_LENGTH`](Self::MAX_CHAIN_LENGTH)
///    certificates.
/// 2. Every certificate of the chain reads as one, and the leaf is not self-signed, which
///    HAIP requires of every `x5c` it defines: "The X.509 certificate signing the request MUST
///    NOT be self-signed." Self-signed is meant as RFC 5280 §3.2 has it: the leaf is
///    self-issued (its subject is its issuer) and its signature verifies with the key it
///    holds. A self-issued leaf that another key signed, a CA that names what it issues after
///    itself, goes on to path building like any other. A `keyUsage` extension is
///    read as DER has it: one with a bit set among the unused bits of its BIT STRING (X.690
///    §11.2.1), or after `decipherOnly`, the last bit RFC 5280 defines, does not read, in a
///    certificate of the chain or in a trust anchor.
/// 3. A path from the leaf to a trust anchor validates, at the validation time: each
///    signature, each validity period, `basicConstraints` and the path length, name
///    constraints on DNS names, and no critical extension that is not understood. The
///    certificates after the leaf are a pool to build the path from, so their order does not
///    matter, and one that is itself a trust anchor adds nothing. Path building and these
///    checks are [`rustls-webpki`](https://docs.rs/rustls-webpki)'s.
/// 4. Every CA certificate of the path that has a `keyUsage` extension asserts
///    `keyCertSign` (RFC 5280 §6.1.4), the trust anchor included, and with an ML-DSA key
///    none of the usages RFC 9881 §5 forbids for one.
/// 5. The trust anchor the path ends at is within its own validity period.
/// 6. A leaf that has a `keyUsage` extension asserts `digitalSignature` or `nonRepudiation`
///    (`contentCommitment`, which qualified seal certificates carry alone), and not
///    `keyCertSign` (RFC 5280 §4.2.1.3). With an ML-DSA key it asserts none of
///    `keyEncipherment`, `dataEncipherment`, `keyAgreement`, `encipherOnly` and
///    `decipherOnly` either (RFC 9881 §5).
/// 7. The leaf's key is one a JWS can be verified with: P-256, P-384, secp256k1 (feature
///    `secp256k1`), Ed25519, RSA of at least 2048 bits, or ML-DSA-44, ML-DSA-65 or ML-DSA-87
///    (feature `ml-dsa`), which resolves to an `AKP` key whose `alg` is its parameter set.
///
/// Certificates are signed with ECDSA on P-256 or P-384 with SHA-256 or SHA-384, with
/// Ed25519, or with RSA from 2048 bits (PKCS #1 v1.5 or PSS) with SHA-256, SHA-384 or
/// SHA-512. SHA-1, P-521 and Brainpool curves are refused.
///
/// With the `ml-dsa` feature, certificates are also signed with ML-DSA-44, ML-DSA-65 or
/// ML-DSA-87 as RFC 9881 has it: pure ML-DSA with the empty context string, by a key of the
/// same parameter set, both named by the algorithm identifier without parameters. A path may
/// mix these with the algorithms above, in either direction. HashML-DSA, which RFC 9881 §8.3
/// keeps out of certificates, is refused, as a key and as a signature. Without the feature,
/// a chain with an ML-DSA key or signature in its path is refused.
///
/// These algorithms are named one by one, and are all there is: the set does not grow with
/// the cryptographic backends another crate of the build enables in `rustls-webpki`.
///
/// # What is not checked
///
/// - **Revocation.** Neither CRLs nor OCSP are consulted. An application that needs it checks
///   the chain itself, or keeps its trust anchors current.
/// - **Extended key usage and certificate policies.** SD-JWT VC and HAIP define none for
///   credential issuers, so any is accepted. The [`KeyRole`] makes no difference either: a
///   chain is validated the same for an issuer and for a holder.
/// - **Name constraints on anything but DNS names**, which is why only a DNS name binds an
///   `iss` ([`X509Certificate::binds`]).
/// - **Whether the chain leaves out the trust anchor.** HAIP forbids an issuer to include
///   it. A verifier that trusts an intermediate CA as an anchor cannot tell an issuer's chain
///   that includes it from a violation, and a copy of an anchor adds no trust, so such a
///   chain validates.
/// - **Who the subject is.** A valid chain says the key belongs to the subject of the leaf
///   under one of the trust anchors, not that this subject may issue a given credential:
///   that is the application's policy, with [`X509Certificate`] to read the subject from.
///
/// # Pinned certificates
///
/// Some parties have no CA to trust them through: a Verifier that signs its requests with
/// one self-signed certificate, as interoperability test beds do with an `x509_hash` client
/// identifier (OID4VP §5.9.3), or an Issuer whose CA is not published. An application that
/// trusts such a certificate pins it ([`with_pinned`](Self::with_pinned)), beside its trust
/// anchors or without any. A pin vouches for nothing but itself: a renewed certificate is
/// pinned again.
///
/// A chain whose leaf is a pinned certificate, byte for byte, validates without a path to a
/// trust anchor and although the leaf may be self-signed: the chain still has at most
/// [`MAX_CHAIN_LENGTH`](Self::MAX_CHAIN_LENGTH) certificates that each read as one, the leaf
/// is within its validity period at the validation time, and its `keyUsage` and key are
/// those of checks 6 and 7, which [`with_pinned`](Self::with_pinned) holds a pin to. The
/// other certificates of the chain play no part. The [issuer
/// path](KeyResolver::resolve_key_and_path_at) has no intermediate CA, and the pinned
/// certificate as its trust anchor. A chain whose leaf differs from every pin is validated as
/// above.
///
/// HAIP forbids a self-signed signing certificate in every `x5c` it defines, the signed
/// requests of `x509_hash` included, so a deployment that follows HAIP pins no self-signed
/// certificate (ADR 0015).
/// The hash an `x509_hash` client identifier carries is the Verifier's claim about the
/// certificate of its own request, not a reason to pin it: what to pin is the application's
/// to know, from its own list of the parties it trusts. To compare a certificate with such a
/// hash, use [`X509Certificate::sha256_thumbprint`].
///
/// Pins apply to every token this resolver validates; to hold one to a single Issuer, give
/// that Issuer its own resolver in an [`IssuerPolicy`](super::IssuerPolicy).
///
/// # The issuer of a token
///
/// With `x5c`, the issuer is the subject of the leaf certificate, and an `iss` claim is not
/// authenticated by the chain (SD-JWT VC §3.5). [`KeyReference::binds_to`] therefore accepts
/// an `iss` only when the leaf binds it, as an `https` URL whose host is one of its DNS names
/// ([`X509Certificate::binds`]), and the SD-JWT VC validator accepts a credential without
/// `iss`.
///
/// Every CA under the trust anchors is trusted to certify the names it puts in a leaf, the
/// subject included: name constraints restrict DNS names in the Subject Alternative Name
/// extension, not a common name. Which mechanism verifies a token also follows from what the
/// token carries, a chain or a `kid`, whenever the application configures resolvers for both,
/// and every trust anchor speaks for every issuer. SD-JWT VC (Security Considerations) asks
/// that an attacker cannot choose the mechanism, and §3.5 that a chain lead to "a trust anchor
/// permitted for the Issuer according to policy": an application holds each issuer to its
/// mechanisms and anchors with a [`PolicyKeyResolver`](super::PolicyKeyResolver), giving
/// [`IssuerPolicy`](super::IssuerPolicy) an `X509Resolver` per set of anchors (ADR 0010).
///
/// # Time
///
/// A validator passes its validation time through [`KeyResolver::resolve_key_at`];
/// [`resolve_key`](KeyResolver::resolve_key) validates at the current time. A resolver that
/// wraps this one must forward `resolve_key_at`, or its chains are validated at the current
/// time whatever the validator asks.
#[derive(Clone)]
pub struct X509Resolver {
    anchors: Vec<Anchor>,
    pinned: Vec<Vec<u8>>,
}

/// A trust anchor: its certificate and when that is valid.
#[derive(Clone)]
struct Anchor {
    der: CertificateDer<'static>,
    not_before: i64,
    not_after: i64,
}

impl X509Resolver {
    /// The most certificates an `x5c` chain may hold.
    pub const MAX_CHAIN_LENGTH: usize = 10;

    /// A resolver trusting `anchors`, DER-encoded certificates: root CAs, or any CA
    /// certificate the application trusts directly.
    ///
    /// Each anchor must be a CA certificate, one whose `basicConstraints` say `cA` and whose
    /// `keyUsage`, if it has one, asserts `keyCertSign`: whoever holds the key of an anchor
    /// can issue certificates this resolver accepts, so a certificate that signs credentials
    /// is refused as an anchor. With the `ml-dsa` feature, an anchor with an ML-DSA key must
    /// also assert none of the usages RFC 9881 §5 forbids for one. One anchor that is refused
    /// refuses them all. A resolver without anchors refuses every chain.
    ///
    /// # Errors
    ///
    /// [`X509Error::InvalidCertificate`] when an anchor is not a certificate,
    /// [`X509Error::TrustAnchorNotCa`] when it is not a CA certificate, and
    /// [`X509Error::TrustAnchorKeyUsage`] when its key usage is not one its ML-DSA key may have.
    pub fn new<I, C>(anchors: I) -> Result<Self, X509Error>
    where
        I: IntoIterator<Item = C>,
        C: Into<Vec<u8>>,
    {
        let anchors = anchors
            .into_iter()
            .enumerate()
            .map(|(index, anchor)| {
                let der = CertificateDer::from(anchor.into());
                let certificate = X509Certificate::parse(&der)
                    .map_err(|e| X509Error::invalid_certificate(index, e))?;
                webpki::anchor_from_trusted_cert(&der)
                    .map_err(|e| X509Error::invalid_certificate(index, e))?;
                if !certificate.is_ca_certificate() {
                    return Err(X509Error::TrustAnchorNotCa { index });
                }
                if !certificate.key_usage_fits_key {
                    return Err(X509Error::TrustAnchorKeyUsage { index });
                }
                Ok(Anchor {
                    der,
                    not_before: certificate.not_before,
                    not_after: certificate.not_after,
                })
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            anchors,
            pinned: Vec::new(),
        })
    }

    /// A resolver trusting every certificate of `pem`, a concatenation of
    /// `-----BEGIN CERTIFICATE-----` blocks.
    ///
    /// # Errors
    ///
    /// [`X509Error::InvalidPem`] when `pem` does not read as PEM or holds no certificate, and
    /// [`X509Error::InvalidCertificate`] when one of them is not a certificate.
    pub fn from_pem(pem: &str) -> Result<Self, X509Error> {
        Self::new(certificates_in_pem(pem)?)
    }

    /// This resolver, also trusting `pinned`, DER-encoded end-entity certificates, each for
    /// itself: a chain whose first certificate is one of them, byte for byte, validates without
    /// a path to a trust anchor and although it is self-signed ([Pinned
    /// certificates](Self#pinned-certificates)).
    ///
    /// Each must be a certificate whose key signs tokens: not a CA certificate (one whose
    /// `basicConstraints` say `cA`, which is a trust anchor if anything), with a `keyUsage`,
    /// if it has one, that allows signing a token, and with a key of a kind the type
    /// documentation lists that decodes as the key of a chain's first certificate does. An
    /// elliptic curve point is not checked to lie on its curve beyond what that decoding does,
    /// which for P-384 is its form only: a point off the curve verifies no signature. One
    /// that is refused refuses them all. The validity period is checked at the validation
    /// time, not here.
    ///
    /// # Errors
    ///
    /// [`X509Error::InvalidCertificate`] when one is not a certificate,
    /// [`X509Error::PinnedCa`] when it is a CA certificate, [`X509Error::PinnedKeyUsage`] when
    /// its key usage does not allow signing a token, and [`X509Error::PinnedKey`] when its key
    /// is of a kind the type documentation does not list, or does not decode. The index is
    /// that among the certificates of this call.
    pub fn with_pinned<I, C>(mut self, pinned: I) -> Result<Self, X509Error>
    where
        I: IntoIterator<Item = C>,
        C: Into<Vec<u8>>,
    {
        for (index, pin) in pinned.into_iter().enumerate() {
            let pin = pin.into();
            let certificate = X509Certificate::parse(&pin)
                .map_err(|e| X509Error::invalid_certificate(index, e))?;
            if certificate.is_ca() {
                return Err(X509Error::PinnedCa { index });
            }
            if !certificate.may_sign_tokens() {
                return Err(X509Error::PinnedKeyUsage { index });
            }
            certificate.public_key().map_err(|e| X509Error::PinnedKey {
                index,
                source: Box::new(e),
            })?;
            self.pinned.push(pin);
        }
        Ok(self)
    }

    /// This resolver, also trusting every certificate of `pem`, a concatenation of
    /// `-----BEGIN CERTIFICATE-----` blocks, as a pinned certificate
    /// ([`with_pinned`](Self::with_pinned)).
    ///
    /// # Errors
    ///
    /// [`X509Error::InvalidPem`] when `pem` does not read as PEM or holds no certificate, and
    /// the errors of [`with_pinned`](Self::with_pinned).
    pub fn with_pinned_pem(self, pem: &str) -> Result<Self, X509Error> {
        self.with_pinned(certificates_in_pem(pem)?)
    }

    /// The trust anchors, DER-encoded.
    pub fn anchors(&self) -> impl Iterator<Item = &[u8]> {
        self.anchors.iter().map(|anchor| anchor.der.as_ref())
    }

    /// The pinned certificates, DER-encoded.
    pub fn pinned(&self) -> impl Iterator<Item = &[u8]> {
        self.pinned.iter().map(Vec::as_slice)
    }

    /// Validates `chain`, the certificates of an `x5c` header, leaf first and DER-encoded, at
    /// `now` (seconds since the Unix epoch), and returns the public key of the leaf.
    ///
    /// # Errors
    ///
    /// An [`X509Error`] naming the first check of the [type documentation](Self) that fails.
    pub fn validate(&self, chain: &[Vec<u8>], now: i64) -> Result<Jwk, X509Error> {
        self.validate_path(chain, now).map(|(key, _)| key)
    }

    /// [`validate`](Self::validate), with the path the leaf validated along: the subject names
    /// of its intermediate CAs, from the leaf's issuer upwards, and the trust anchor.
    fn validate_path(&self, chain: &[Vec<u8>], now: i64) -> Result<(Jwk, IssuerPath), X509Error> {
        let (leaf_der, intermediates) = chain.split_first().ok_or(X509Error::EmptyChain)?;
        if chain.len() > Self::MAX_CHAIN_LENGTH {
            return Err(X509Error::ChainTooLong {
                length: chain.len(),
                max: Self::MAX_CHAIN_LENGTH,
            });
        }
        let certificates = chain
            .iter()
            .enumerate()
            .map(|(index, certificate)| {
                X509Certificate::parse(certificate)
                    .map_err(|e| X509Error::invalid_certificate(index, e))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let leaf = &certificates[0];
        let time = u64::try_from(now)
            .map(|now| UnixTime::since_unix_epoch(Duration::from_secs(now)))
            .map_err(|_| X509Error::InvalidTime(now))?;
        if self.pinned.contains(leaf_der) {
            // Its key usage and key were checked when it was pinned.
            if let Some(outside) = outside_validity(now, leaf.not_before, leaf.not_after) {
                return Err(X509Error::PathValidation(Box::new(outside)));
            }
            return Ok((
                leaf.public_key()?,
                IssuerPath::new(Vec::new(), leaf_der.clone()),
            ));
        }
        if leaf.is_self_signed() {
            return Err(X509Error::SelfSigned);
        }

        let anchors = self
            .anchors
            .iter()
            .map(|anchor| webpki::anchor_from_trusted_cert(&anchor.der))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| X509Error::PathValidation(Box::new(e)))?;
        // What `rustls-webpki` leaves to its caller, for each path it has verified; an error
        // makes path building try another one.
        let check_path = |path: &webpki::VerifiedPath<'_>| {
            // A CA certificate with a `keyUsage` that lacks `keyCertSign` issues nothing.
            for intermediate in path.intermediate_certificates() {
                let der = intermediate.der();
                let may_issue = certificates
                    .iter()
                    .find(|certificate| certificate.der == der.as_ref())
                    .is_some_and(X509Certificate::may_issue);
                if !may_issue {
                    return Err(webpki::Error::EndEntityUsedAsCa);
                }
            }
            anchor_validity(path.anchor(), anchors.iter().zip(&self.anchors), now).map(|_| ())
        };
        let intermediates: Vec<CertificateDer<'_>> = intermediates
            .iter()
            .map(|certificate| CertificateDer::from(certificate.as_slice()))
            .collect();
        let leaf_der = CertificateDer::from(leaf_der.as_slice());
        let end_entity =
            EndEntityCert::try_from(&leaf_der).map_err(|e| X509Error::invalid_certificate(0, e))?;
        let path = end_entity
            .verify_for_usage(
                SIGNATURE_ALGORITHMS,
                &anchors,
                &intermediates,
                time,
                AnyExtendedKeyUsage,
                None,
                Some(&check_path),
            )
            .map_err(|e| X509Error::PathValidation(Box::new(e)))?;
        let anchor = anchor_validity(path.anchor(), anchors.iter().zip(&self.anchors), now)
            .map_err(|e| X509Error::PathValidation(Box::new(e)))?;
        // `rustls-webpki` adds the intermediates as it builds the path from the leaf, so the
        // leaf's issuer comes first. Each is a certificate of the chain, which `check_path`
        // has found there; one that is not would leave a CA out of the path, so it fails.
        let intermediates = path
            .intermediate_certificates()
            .map(|intermediate| {
                certificates
                    .iter()
                    .find(|certificate| certificate.der == intermediate.der().as_ref())
                    .map(|certificate| certificate.subject_der.clone())
            })
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| {
                X509Error::PathValidation(
                    "an intermediate CA of the path is not in the chain".into(),
                )
            })?;

        if !leaf.may_sign_tokens() {
            return Err(X509Error::KeyUsage);
        }
        Ok((
            leaf.public_key()?,
            IssuerPath::new(intermediates, anchor.der.to_vec()),
        ))
    }
}

impl fmt::Debug for X509Resolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("X509Resolver")
            .field("anchors", &self.anchors.len())
            .field("pinned", &self.pinned.len())
            .finish()
    }
}

#[async_trait::async_trait]
impl KeyResolver for X509Resolver {
    async fn resolve_key(
        &self,
        key: &KeyReference,
        role: KeyRole,
    ) -> Result<Jwk, KeyResolutionError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| {
                i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
            });
        self.resolve_key_at(key, role, now).await
    }

    async fn resolve_key_at(
        &self,
        key: &KeyReference,
        _: KeyRole,
        now: i64,
    ) -> Result<Jwk, KeyResolutionError> {
        match key {
            KeyReference::X509Chain(chain) => {
                self.validate(chain, now).map_err(KeyResolutionError::new)
            }
            other => Err(KeyResolutionError::unsupported(other)),
        }
    }

    /// The key, with the subject names of the intermediate CAs of the path the chain
    /// validates along and, as its trust anchor, the first of the configured certificates of
    /// the anchor the path ends at that is valid at `now`: one anchor has one answer, however
    /// many certificates of its name, key and name constraints are configured.
    async fn resolve_key_and_path_at(
        &self,
        key: &KeyReference,
        _: KeyRole,
        now: i64,
    ) -> Result<ResolvedKey, KeyResolutionError> {
        match key {
            KeyReference::X509Chain(chain) => self
                .validate_path(chain, now)
                .map(|(key, path)| ResolvedKey::new(key).with_issuer_path(path))
                .map_err(KeyResolutionError::new),
            other => Err(KeyResolutionError::unsupported(other)),
        }
    }
}

/// The first certificate configured as the trust anchor `used` that is valid at `now`; the
/// error of the last one that is not, otherwise.
///
/// `rustls-webpki` reads a trust anchor as a name, a key and name constraints, without a
/// validity period, so `used` stands for every configured certificate with those three alike.
/// A certificate with the same name and key and other constraints is another anchor, which
/// the path was not verified under: it lends this one no validity.
fn anchor_validity<'a, 'b>(
    used: &TrustAnchor<'_>,
    configured: impl IntoIterator<Item = (&'b TrustAnchor<'b>, &'a Anchor)>,
    now: i64,
) -> Result<&'a Anchor, webpki::Error> {
    let mut error = webpki::Error::UnknownIssuer;
    for (anchor, certificate) in configured {
        if anchor.subject != used.subject
            || anchor.subject_public_key_info != used.subject_public_key_info
            || anchor.name_constraints != used.name_constraints
        {
            continue;
        }
        match outside_validity(now, certificate.not_before, certificate.not_after) {
            None => return Ok(certificate),
            Some(outside) => error = outside,
        }
    }
    Err(error)
}

/// The certificates of `pem`, a concatenation of `-----BEGIN CERTIFICATE-----` blocks,
/// DER-encoded; at least one.
fn certificates_in_pem(pem: &str) -> Result<Vec<Vec<u8>>, X509Error> {
    let certificates = CertificateDer::pem_slice_iter(pem.as_bytes())
        .map(|certificate| certificate.map(|certificate| certificate.to_vec()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| X509Error::InvalidPem(e.to_string()))?;
    if certificates.is_empty() {
        return Err(X509Error::InvalidPem("no certificate".to_owned()));
    }
    Ok(certificates)
}

/// Why a certificate valid from `not_before` to `not_after`, both inclusive and in seconds
/// since the Unix epoch, is not valid at `now`; `None` when it is.
fn outside_validity(now: i64, not_before: i64, not_after: i64) -> Option<webpki::Error> {
    let time = |seconds: i64| {
        UnixTime::since_unix_epoch(Duration::from_secs(u64::try_from(seconds).unwrap_or(0)))
    };
    if now < not_before {
        Some(webpki::Error::CertNotValidYet {
            time: time(now),
            not_before: time(not_before),
        })
    } else if now > not_after {
        Some(webpki::Error::CertExpired {
            time: time(now),
            not_after: time(not_after),
        })
    } else {
        None
    }
}

/// The algorithms a certificate of a path may be signed with, each one named: ECDSA on P-256
/// or P-384 with SHA-256 or SHA-384, Ed25519, and RSA from 2048 bits with PKCS #1 v1.5 or PSS
/// and SHA-256, SHA-384 or SHA-512, which `rustls-webpki` verifies with `ring`; with the
/// `ml-dsa` feature, those of RFC 9881 too, which this crate verifies.
///
/// `webpki::ALL_VERIFICATION_ALGS` is not this list: it holds the algorithms of every backend
/// the build enables in `rustls-webpki`, whichever crate asked for it, so what a resolver
/// accepts would follow the dependencies of the application.
static SIGNATURE_ALGORITHMS: &[&dyn SignatureVerificationAlgorithm] = &[
    webpki::ring::ECDSA_P256_SHA256,
    webpki::ring::ECDSA_P256_SHA384,
    webpki::ring::ECDSA_P384_SHA256,
    webpki::ring::ECDSA_P384_SHA384,
    webpki::ring::ED25519,
    webpki::ring::RSA_PKCS1_2048_8192_SHA256,
    webpki::ring::RSA_PKCS1_2048_8192_SHA384,
    webpki::ring::RSA_PKCS1_2048_8192_SHA512,
    webpki::ring::RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
    webpki::ring::RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
    webpki::ring::RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
    webpki::ring::RSA_PKCS1_3072_8192_SHA384,
    webpki::ring::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
    webpki::ring::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
    webpki::ring::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
    #[cfg(feature = "ml-dsa")]
    &ML_DSA_SIGNATURES[0],
    #[cfg(feature = "ml-dsa")]
    &ML_DSA_SIGNATURES[1],
    #[cfg(feature = "ml-dsa")]
    &ML_DSA_SIGNATURES[2],
];

/// ML-DSA as the signature algorithm of a certificate (RFC 9881 §3), which `rustls-webpki`
/// verifies a path with next to its own algorithms. The signature is pure ML-DSA over the
/// DER-encoded `TBSCertificate`, its context string "left to its default value: the empty
/// string", so a certificate verifies as an ML-DSA JWS does.
///
/// The signature and the key carry the same algorithm identifier, "a SEQUENCE of one
/// component, the OID id-ml-dsa-*": "The contents of the parameters component for each
/// algorithm MUST be absent" (RFC 9881 §2). `rustls-webpki` compares both octet for octet with
/// what an algorithm declares, so an identifier with parameters, a NULL included, is not
/// ML-DSA to it, and a signature of one parameter set does not verify under a key of another
/// or of another kind. HashML-DSA has identifiers of its own, which no algorithm here
/// declares (RFC 9881 §8.3).
#[cfg(feature = "ml-dsa")]
#[derive(Debug)]
struct MlDsaSignature {
    set: ParameterSet,
    /// The content of the `AlgorithmIdentifier`: the DER-encoded OID, and nothing after it.
    algorithm: &'static [u8],
}

#[cfg(feature = "ml-dsa")]
static ML_DSA_SIGNATURES: [MlDsaSignature; 3] = [
    MlDsaSignature {
        set: ParameterSet::MlDsa44,
        algorithm: &[
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11,
        ],
    },
    MlDsaSignature {
        set: ParameterSet::MlDsa65,
        algorithm: &[
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
        ],
    },
    MlDsaSignature {
        set: ParameterSet::MlDsa87,
        algorithm: &[
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
        ],
    },
];

#[cfg(feature = "ml-dsa")]
impl SignatureVerificationAlgorithm for MlDsaSignature {
    /// `public_key` is the content of the `subjectPublicKey` BIT STRING, the encoded key
    /// itself (RFC 9881 §4); one of another length than the parameter set's verifies nothing.
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        if ml_dsa::verify_encoded(self.set, public_key, message, signature) {
            Ok(())
        } else {
            Err(InvalidSignature)
        }
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        AlgorithmIdentifier::from_slice(self.algorithm)
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        AlgorithmIdentifier::from_slice(self.algorithm)
    }
}

/// Who issued a certificate, as RFC 5280 §3.2 tells them apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Issuance {
    /// A CA of another name.
    Other,
    /// A CA of the subject's own name, with another key: self-issued.
    SelfIssued,
    /// The subject, with its own key: self-issued and self-signed.
    SelfSigned,
}

/// Whether the signature of `certificate`, decoded from `der`, verifies with the key it holds
/// itself, as `rustls-webpki` verifies one certificate's signature with another's key: over
/// the `TBSCertificate` as `der` carries it, by the algorithm of [`SIGNATURE_ALGORITHMS`]
/// whose identifiers are, octet for octet, the content of the certificate's signature
/// algorithm and of its key's algorithm. With no such algorithm the signature verifies with
/// nothing, so no path can rest on it either.
///
/// The `TBSCertificate` is not encoded again from what was decoded: `x509-cert` reads some
/// encodings that DER writes otherwise, such as an explicit `critical FALSE`, which DER leaves
/// out as the default (X.690 §11.5), and the signature is over the octets as they are.
fn signed_by_own_key(der: &[u8], certificate: &Certificate) -> Result<bool, x509_cert::der::Error> {
    let (message, signature_algorithm) = AnyRef::from_der(der)?.sequence(|reader| {
        let tbs = reader.tlv_bytes()?;
        let algorithm = AnyRef::decode(reader)?;
        // The signature, which `certificate` has already read.
        reader.tlv_bytes()?;
        Ok::<_, x509_cert::der::Error>((tbs, algorithm.value()))
    })?;
    let key = certificate.tbs_certificate().subject_public_key_info();
    // The content of the key's `AlgorithmIdentifier`: its OID and its parameters, if any. An
    // `AlgorithmIdentifier` has no DEFAULT to leave out, and DER reads only the one encoding of
    // an OID and of a length, so this content is the one `der` carries.
    let mut key_algorithm = key.algorithm.oid.to_der()?;
    if let Some(parameters) = &key.algorithm.parameters {
        key_algorithm.extend(parameters.to_der()?);
    }
    Ok(SIGNATURE_ALGORITHMS
        .iter()
        .filter(|algorithm| {
            algorithm.signature_alg_id().as_ref() == signature_algorithm
                && algorithm.public_key_alg_id().as_ref() == key_algorithm
        })
        .any(|algorithm| {
            algorithm
                .verify_signature(
                    key.subject_public_key.raw_bytes(),
                    message,
                    certificate.signature().raw_bytes(),
                )
                .is_ok()
        }))
}

/// Accepts any extended key usage, and a certificate without one: the specifications that
/// use `x5c` here define none.
struct AnyExtendedKeyUsage;

impl ExtendedKeyUsageValidator for AnyExtendedKeyUsage {
    fn validate(&self, iter: KeyPurposeIdIter<'_, '_>) -> Result<(), webpki::Error> {
        // Reading every entry still refuses an extension that is not a list of OIDs.
        for purpose in iter {
            purpose?;
        }
        Ok(())
    }
}

/// The `keyUsage` bits this module reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Usage {
    digital_signature: bool,
    non_repudiation: bool,
    key_cert_sign: bool,
}

/// What an X.509 certificate says: its subject and issuer, the names of its Subject
/// Alternative Name extension, its validity period, its key identifiers and its public key.
/// [`chain_matches_authority_key_identifiers`](Self::chain_matches_authority_key_identifiers)
/// answers an `aki` trusted authorities query of OID4VP for a whole `x5c` chain.
///
/// Reading a certificate verifies nothing: [`X509Resolver`] decides whether it is trusted.
/// With an `x5c` header the issuer of a token is the subject of the first certificate, so this
/// is what an application reads to decide whether that issuer may say what the token says.
///
/// # Examples
///
/// ```
/// use identity_kit::resolver::{KeyReference, X509Certificate};
///
/// /// The subject of the certificate that signed a token, when it was signed with `x5c`.
/// fn signer(key: &KeyReference) -> Option<String> {
///     let KeyReference::X509Chain(chain) = key else { return None };
///     let leaf = X509Certificate::from_der(chain.first()?).ok()?;
///     Some(leaf.subject().to_owned())
/// }
/// # let _ = signer;
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct X509Certificate {
    der: Vec<u8>,
    subject: String,
    subject_der: Vec<u8>,
    alternative_names: BTreeSet<Vec<u8>>,
    issuer: String,
    issuer_der: Vec<u8>,
    issuance: Issuance,
    ca: bool,
    dns_names: Vec<String>,
    uris: Vec<String>,
    not_before: i64,
    not_after: i64,
    subject_key_identifier: Option<Vec<u8>>,
    authority_key_identifier: Option<Vec<u8>>,
    key_usage: Option<Usage>,
    public_key: Vec<u8>,
    /// Whether the `keyUsage`, if there is one, is one the key may have: on an ML-DSA key,
    /// none of `keyEncipherment`, `dataEncipherment`, `keyAgreement`, `encipherOnly` and
    /// `decipherOnly` (RFC 9881 §5).
    ///
    /// The other rule of that section, at least one of `digitalSignature`, `nonRepudiation`,
    /// `keyCertSign` and `cRLSign`, is no check of its own: [`may_issue`](Self::may_issue)
    /// and [`may_sign_tokens`](Self::may_sign_tokens) each ask for the bit their use needs.
    key_usage_fits_key: bool,
}

impl X509Certificate {
    /// Reads a DER-encoded certificate.
    ///
    /// # Errors
    ///
    /// [`X509Error::InvalidCertificate`], with index 0, when `der` is not a certificate or one
    /// of the extensions read here is malformed.
    pub fn from_der(der: &[u8]) -> Result<Self, X509Error> {
        Self::parse(der).map_err(|e| X509Error::invalid_certificate(0, e))
    }

    fn parse(der: &[u8]) -> Result<Self, x509_cert::der::Error> {
        let certificate = Certificate::from_der(der)?;
        let tbs = certificate.tbs_certificate();
        let (mut dns_names, mut uris) = (Vec::new(), Vec::new());
        let mut alternative_names = BTreeSet::new();
        if let Some((_, SubjectAltName(names))) = tbs.get_extension::<SubjectAltName>()? {
            for name in names {
                alternative_names.insert(name.to_der()?);
                match name {
                    GeneralName::DnsName(name) => dns_names.push(name.to_string()),
                    GeneralName::UniformResourceIdentifier(uri) => uris.push(uri.to_string()),
                    _ => {}
                }
            }
        }
        let subject_key_identifier = tbs
            .get_extension::<SubjectKeyIdentifier>()?
            .map(|(_, identifier)| identifier.0.as_bytes().to_vec());
        let authority_key_identifier = tbs
            .get_extension::<AuthorityKeyIdentifier>()?
            .and_then(|(_, identifier)| identifier.key_identifier)
            .map(|identifier| identifier.as_bytes().to_vec());
        let key_usage = key_usage(tbs)?;
        // "ML-DSA subject public keys cannot be used to establish keys or encrypt data, so the
        // keyUsage extension MUST NOT have any of the following bits set" (RFC 9881 §5). Without
        // the `ml-dsa` feature no key is used as an ML-DSA key, and the rule is not applied.
        let ml_dsa_key = cfg!(feature = "ml-dsa")
            && ML_DSA.contains(
                &tbs.subject_public_key_info()
                    .algorithm
                    .oid
                    .to_string()
                    .as_str(),
            );
        let key_usage_fits_key = !ml_dsa_key
            || key_usage.as_ref().is_none_or(|usage| {
                !(usage.key_encipherment()
                    || usage.data_encipherment()
                    || usage.key_agreement()
                    || usage.encipher_only()
                    || usage.decipher_only())
            });
        let key_usage = key_usage.map(|usage| Usage {
            digital_signature: usage.digital_signature(),
            non_repudiation: usage.non_repudiation(),
            key_cert_sign: usage.key_cert_sign(),
        });
        let ca = tbs
            .get_extension::<BasicConstraints>()?
            .is_some_and(|(_, constraints)| constraints.ca);
        let issuance = if tbs.subject().to_der()? != tbs.issuer().to_der()? {
            Issuance::Other
        } else if signed_by_own_key(der, &certificate)? {
            Issuance::SelfSigned
        } else {
            Issuance::SelfIssued
        };
        let seconds = |time: x509_cert::time::Time| {
            i64::try_from(time.to_unix_duration().as_secs()).unwrap_or(i64::MAX)
        };
        Ok(Self {
            der: der.to_vec(),
            subject: tbs.subject().to_string(),
            subject_der: tbs.subject().to_der()?,
            alternative_names,
            issuer: tbs.issuer().to_string(),
            issuer_der: tbs.issuer().to_der()?,
            issuance,
            ca,
            dns_names,
            uris,
            not_before: seconds(tbs.validity().not_before),
            not_after: seconds(tbs.validity().not_after),
            subject_key_identifier,
            authority_key_identifier,
            key_usage,
            public_key: tbs.subject_public_key_info().to_der()?,
            key_usage_fits_key,
        })
    }

    /// The certificate, DER-encoded.
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// The subject's distinguished name, as a string (RFC 4514): `CN=Example Issuer,O=Example,C=DE`.
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// Whether this certificate and `other` are issued to one subject by one CA: their
    /// issuer distinguished names are equal, and so are their subject distinguished names.
    /// Names are compared byte for byte, as RFC 5280 §7.1 lets a comparison be done that
    /// knows no more than the encoding. A certificate with an empty subject is identified by
    /// its Subject Alternative Name extension (RFC 5280 §4.1.2.6): two such certificates have
    /// one subject when they carry the same set of names, and at least one.
    ///
    /// A subject name is unique among the certificates of one CA (RFC 5280 §4.1.2.6), and
    /// only there: another CA can give it to another party, so the same subject from two
    /// issuers is two subjects. Neither can the issuer's name tell two CAs apart that have one
    /// name from two parent CAs or under two trust anchors: whoever compares subjects compares
    /// the paths the chains validate along as well ([`KeyResolver::resolve_key_and_path_at`]).
    ///
    /// Nothing is verified: two certificates anyone made can say they have one subject.
    pub fn same_subject(&self, other: &Self) -> bool {
        // An empty `RDNSequence`.
        const EMPTY: [u8; 2] = [0x30, 0x00];
        if self.issuer_der != other.issuer_der || self.subject_der != other.subject_der {
            return false;
        }
        self.subject_der != EMPTY
            || (!self.alternative_names.is_empty()
                && self.alternative_names == other.alternative_names)
    }

    /// The issuer's distinguished name, as a string (RFC 4514).
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Whether the subject and the issuer are the same name (RFC 5280 §3.2): a self-signed
    /// certificate, one a CA issued to itself, or one a CA issued under its own name.
    pub fn is_self_issued(&self) -> bool {
        self.issuance != Issuance::Other
    }

    /// Whether the certificate is self-signed (RFC 5280 §3.2): self-issued, and its signature
    /// verifies with the key it holds, by one of the algorithms a path may be signed with
    /// ([`X509Resolver`]). A self-issued certificate that another key signed is not.
    pub fn is_self_signed(&self) -> bool {
        self.issuance == Issuance::SelfSigned
    }

    /// Whether the `basicConstraints` extension says the subject is a CA.
    pub fn is_ca(&self) -> bool {
        self.ca
    }

    /// The `dNSName` entries of the Subject Alternative Name extension.
    pub fn dns_names(&self) -> &[String] {
        &self.dns_names
    }

    /// The `uniformResourceIdentifier` entries of the Subject Alternative Name extension.
    pub fn uris(&self) -> &[String] {
        &self.uris
    }

    /// The start of the validity period, in seconds since the Unix epoch.
    pub fn not_before(&self) -> i64 {
        self.not_before
    }

    /// The end of the validity period, in seconds since the Unix epoch.
    pub fn not_after(&self) -> i64 {
        self.not_after
    }

    /// The Subject Key Identifier extension, if present.
    pub fn subject_key_identifier(&self) -> Option<&[u8]> {
        self.subject_key_identifier.as_deref()
    }

    /// The `keyIdentifier` of the Authority Key Identifier extension, if present: what an
    /// `aki` trusted authorities query of OID4VP §6.1.1.1 compares, base64url-encoded.
    pub fn authority_key_identifier(&self) -> Option<&[u8]> {
        self.authority_key_identifier.as_deref()
    }

    /// The key purposes of the Extended Key Usage extension, as object identifiers in dotted
    /// decimal notation; empty without the extension.
    ///
    /// [`X509Resolver`] accepts a certificate whatever they are. A credential format that
    /// reserves one for its issuers, as ISO/IEC 18013-5 does, checks it itself.
    ///
    /// # Errors
    ///
    /// [`X509Error::InvalidCertificate`], with index 0, when the extension is not a list of
    /// object identifiers or occurs twice.
    pub fn extended_key_usage(&self) -> Result<Vec<String>, X509Error> {
        let purposes = Certificate::from_der(&self.der).and_then(|certificate| {
            let extension = certificate
                .tbs_certificate()
                .get_extension::<ExtendedKeyUsage>()?;
            Ok(
                extension.map_or_else(Vec::new, |(_, ExtendedKeyUsage(purposes))| {
                    purposes.iter().map(ToString::to_string).collect()
                }),
            )
        });
        purposes.map_err(|e| X509Error::invalid_certificate(0, e))
    }

    /// The SHA-256 hash of the DER encoding, base64url-encoded: the `x5t#S256` of RFC 7515
    /// §4.1.8 and the value of an `x509_hash` client identifier of OID4VP §5.9.3.
    pub fn sha256_thumbprint(&self) -> String {
        base64url::encode(&Sha256::digest(&self.der))
    }

    /// The subject's public key.
    ///
    /// # Errors
    ///
    /// [`X509Error::UnsupportedKey`] for a key no JWS algorithm of this crate uses, an ML-DSA
    /// key without the `ml-dsa` feature included, and [`X509Error::InvalidKey`] for one that
    /// does not decode.
    pub fn public_key(&self) -> Result<Jwk, X509Error> {
        jwk_from_spki(&self.public_key)
    }

    /// Whether this certificate binds `identifier`, the `iss` of a token it signed: an `https`
    /// URL whose host is one of the `dNSName` entries of the Subject Alternative Name
    /// extension.
    ///
    /// The URL must be written the one way every parser reads alike, since the `iss` goes on
    /// to other components as a string: no credentials, query or fragment, a domain name
    /// rather than an IP address as host, in lower case and, when internationalized, in its
    /// ASCII form, with nothing a URL parser would normalize away. A port and a path are the
    /// issuer's own. Wildcard names bind nothing.
    ///
    /// A `uniformResourceIdentifier` entry binds nothing, an `https` URL or a DID alike: name
    /// constraints on DNS names, which is how a CA is usually confined to its domains, do not
    /// reach URIs, so a confined CA could certify any. [`uris`](Self::uris) has them for an
    /// application that trusts its CAs with that.
    pub fn binds(&self, identifier: &str) -> bool {
        let Ok(url) = url::Url::parse(identifier) else {
            return false;
        };
        if url.scheme() != "https"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return false;
        }
        let Some(url::Host::Domain(host)) = url.host() else {
            return false;
        };
        // The parser accepts and repairs much that is not the URL it returns (white space,
        // backslashes, an upper-case or percent-encoded host); only what it returns unchanged
        // is bound, give or take the `/` of an empty path.
        let canonical = url.as_str();
        let written_canonically = identifier == canonical
            || (url.path() == "/" && canonical.strip_suffix('/') == Some(identifier));
        written_canonically
            && self
                .dns_names
                .iter()
                .any(|name| !name.contains('*') && name.eq_ignore_ascii_case(host))
    }

    /// Whether `chain`, the certificates of an `x5c` header, matches an `aki` trusted
    /// authorities query (OID4VP §6.1.1.1, which HAIP §5 requires a Wallet to support): whether
    /// the [`authority_key_identifier`](Self::authority_key_identifier) of one of its
    /// certificates equals one of `identifiers`, given base64url-encoded as the query gives them.
    ///
    /// Any certificate of the chain may match, as the chain can hold the whole path or a part
    /// of it, or a single certificate. One without the extension, or whose extension has no
    /// `keyIdentifier`, matches nothing.
    ///
    /// The chain is read, not validated: a Wallet uses this to select the credentials it
    /// presents, and a Verifier validates the chain of what it receives with
    /// [`X509Resolver`].
    ///
    /// # Errors
    ///
    /// - [`X509Error::InvalidKeyIdentifier`] when one of `identifiers` is not base64url.
    /// - [`X509Error::EmptyChain`] for a chain without certificates, which an `x5c` header
    ///   cannot be (RFC 7515 §4.1.6).
    /// - [`X509Error::InvalidCertificate`] when a certificate of the chain does not decode,
    ///   whether or not another one matches.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity_kit::resolver::{KeyReference, X509Certificate, X509Error};
    ///
    /// /// Whether a credential signed under `key` answers the `aki` values of a query.
    /// fn answers(key: &KeyReference, aki: &[String]) -> Result<bool, X509Error> {
    ///     match key {
    ///         KeyReference::X509Chain(chain) => {
    ///             X509Certificate::chain_matches_authority_key_identifiers(chain, aki)
    ///         }
    ///         _ => Ok(false),
    ///     }
    /// }
    /// # let _ = answers;
    /// ```
    pub fn chain_matches_authority_key_identifiers<I>(
        chain: &[Vec<u8>],
        identifiers: I,
    ) -> Result<bool, X509Error>
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        let identifiers = identifiers
            .into_iter()
            .enumerate()
            .map(|(index, identifier)| {
                base64url::decode(identifier.as_ref())
                    .map_err(|_| X509Error::InvalidKeyIdentifier { index })
            })
            .collect::<Result<Vec<_>, _>>()?;
        if chain.is_empty() {
            return Err(X509Error::EmptyChain);
        }
        let certificates = chain
            .iter()
            .enumerate()
            .map(|(index, der)| {
                Self::parse(der).map_err(|e| X509Error::invalid_certificate(index, e))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(certificates.iter().any(|certificate| {
            certificate
                .authority_key_identifier()
                .is_some_and(|aki| identifiers.iter().any(|identifier| identifier == aki))
        }))
    }

    /// Whether this is a CA certificate: one whose `basicConstraints` say `cA` and whose
    /// `keyUsage`, if it has one, asserts `keyCertSign` (RFC 5280 §4.2.1.3, §6.1.4).
    fn is_ca_certificate(&self) -> bool {
        self.ca && self.key_usage.is_none_or(|usage| usage.key_cert_sign)
    }

    /// Whether this certificate may issue others: a CA certificate whose `keyUsage`, if it has
    /// one, is one its key may have.
    fn may_issue(&self) -> bool {
        self.is_ca_certificate() && self.key_usage_fits_key
    }

    /// Whether this certificate's `keyUsage`, if it has one, lets its key sign a token:
    /// `digitalSignature` or `nonRepudiation`, and not `keyCertSign`, and one its key may have.
    fn may_sign_tokens(&self) -> bool {
        self.key_usage.is_none_or(|usage| {
            (usage.digital_signature || usage.non_repudiation) && !usage.key_cert_sign
        }) && self.key_usage_fits_key
    }
}

impl fmt::Debug for X509Certificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("X509Certificate")
            .field("subject", &self.subject)
            .field("issuer", &self.issuer)
            .field("dns_names", &self.dns_names)
            .field("uris", &self.uris)
            .field("not_before", &self.not_before)
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

/// The `keyUsage` extension of a certificate, if it has one (RFC 5280 §4.2.1.3).
///
/// Every check of a key usage reads single bits, so two readers must not see different bits
/// in one extension. The BIT STRING is therefore read as DER has it, and refused otherwise:
///
/// - Its unused bits are zero (X.690 §11.2.1). A decoder that ignores them reads a bit set
///   there as absent, another one reads it as asserted.
/// - No bit after `decipherOnly`, the last of the nine RFC 5280 defines, is set: a certificate
///   that asserts a tenth usage asserts one nothing here can judge.
///
/// Trailing zero bits, which DER removes from a named bit list (X.690 §11.2.2), say the same
/// to every reader and are accepted, up to the 16 bits `x509-cert` reads.
fn key_usage(tbs: &x509_cert::TbsCertificate) -> Result<Option<KeyUsage>, x509_cert::der::Error> {
    // An error for an extension that occurs twice, so the one read below is the only one.
    let Some((_, usage)) = tbs.get_extension::<KeyUsage>()? else {
        return Ok(None);
    };
    for extension in tbs.extensions().into_iter().flatten() {
        if extension.extn_id != KeyUsage::OID {
            continue;
        }
        let bits = BitStringRef::from_der(extension.extn_value.as_bytes())?;
        let octets = bits.raw_bytes();
        let unused = octets
            .last()
            .map_or(0, |last| last & !(0xff << bits.unused_bits()));
        let undefined = octets.get(1).map_or(0, |second| second & 0x7f);
        if unused != 0 || undefined != 0 {
            return Err(Tag::BitString.value_error().into());
        }
    }
    Ok(Some(usage))
}

/// The JWK of a DER-encoded `SubjectPublicKeyInfo`, whatever its algorithm.
fn jwk_from_spki(der: &[u8]) -> Result<Jwk, X509Error> {
    let invalid = |e: &dyn fmt::Display| X509Error::InvalidKey(e.to_string());
    let spki = SubjectPublicKeyInfoRef::from_der(der).map_err(|e| invalid(&e))?;
    let key = spki.subject_public_key.raw_bytes();
    let algorithm = spki.algorithm.oid.to_string();
    match algorithm.as_str() {
        EC_PUBLIC_KEY => {
            let curve = spki
                .algorithm
                .parameters_oid()
                .map_err(|e| invalid(&e))?
                .to_string();
            match curve.as_str() {
                SECP256R1 => Jwk::from_p256_public(key).map_err(|e| invalid(&e)),
                SECP384R1 => p384_jwk(key),
                #[cfg(feature = "secp256k1")]
                SECP256K1 => Jwk::from_secp256k1_public(key).map_err(|e| invalid(&e)),
                _ => Err(X509Error::UnsupportedKey(format!("elliptic curve {curve}"))),
            }
        }
        ED25519 => Jwk::from_ed25519_public(key).map_err(|e| invalid(&e)),
        RSA_ENCRYPTION => {
            let jwk = Jwk::from_pkcs1_der(key).map_err(|e| invalid(&e))?;
            // `from_pkcs1_der` drops leading zero octets, so the first octet is the top one.
            let (modulus, _) = jwk.rsa_public_components().map_err(|e| invalid(&e))?;
            let bits = modulus
                .first()
                .map_or(0, |&top| modulus.len() * 8 - top.leading_zeros() as usize);
            if bits < MIN_RSA_BITS {
                return Err(X509Error::UnsupportedKey(format!(
                    "RSA key of {bits} bits, shorter than {MIN_RSA_BITS}"
                )));
            }
            Ok(jwk)
        }
        // The parameter set is the one the OID names, its parameters absent and the key of
        // that set's length (RFC 9881 §2, §4).
        #[cfg(feature = "ml-dsa")]
        ml_dsa if ML_DSA.contains(&ml_dsa) => {
            Jwk::from_spki_der(KeyType::Akp, der).map_err(|e| invalid(&e))
        }
        _ => Err(X509Error::UnsupportedKey(format!("algorithm {algorithm}"))),
    }
}

/// The JWK of an uncompressed P-384 point, `0x04 || x || y`.
fn p384_jwk(point: &[u8]) -> Result<Jwk, X509Error> {
    const COORDINATE: usize = 48;
    let invalid = || X509Error::InvalidKey("not an uncompressed P-384 point".to_owned());
    let (tag, coordinates) = point.split_first().ok_or_else(invalid)?;
    if *tag != 0x04 || coordinates.len() != 2 * COORDINATE {
        return Err(invalid());
    }
    let (x, y) = coordinates.split_at(COORDINATE);
    serde_json::from_value(serde_json::json!({
        "kty": "EC",
        "crv": "P-384",
        "x": base64url::encode(x),
        "y": base64url::encode(y),
    }))
    .map_err(|e| X509Error::InvalidKey(e.to_string()))
}

/// Why an `x5c` chain yields no key, or cannot be matched against Authority Key Identifiers.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum X509Error {
    /// The chain holds no certificate.
    #[error("the certificate chain is empty")]
    EmptyChain,
    /// The chain holds more certificates than [`X509Resolver::MAX_CHAIN_LENGTH`].
    #[error("the certificate chain has {length} certificates, more than {max}")]
    ChainTooLong {
        /// The number of certificates.
        length: usize,
        /// The limit.
        max: usize,
    },
    /// A certificate does not decode.
    #[error("certificate {index} is invalid: {source}")]
    InvalidCertificate {
        /// The index of the certificate in the chain, among the trust anchors, or among the
        /// pinned certificates.
        index: usize,
        /// Why it does not decode.
        #[source]
        source: Box<dyn Error + Send + Sync>,
    },
    /// The PEM text does not hold certificates.
    #[error("invalid PEM: {0}")]
    InvalidPem(String),
    /// The first certificate is self-signed (RFC 5280 §3.2): its subject is its issuer, and
    /// its signature verifies with its own key, and it is not pinned. HAIP forbids it, and a
    /// certificate is not a trust anchor because a token carries it.
    #[error("the signing certificate is self-signed")]
    SelfSigned,
    /// The validation time is before the Unix epoch.
    #[error("the validation time {0} is before 1970")]
    InvalidTime(i64),
    /// No path from the first certificate to a trust anchor validates: an unknown issuer, a
    /// wrong signature, an expired certificate, a CA constraint. The source says which. For
    /// a pinned first certificate, it is outside its validity period.
    #[error("the certificate chain does not validate: {0}")]
    PathValidation(#[source] Box<dyn Error + Send + Sync>),
    /// A trust anchor is not a CA certificate, or its `keyUsage` lacks `keyCertSign`.
    #[error("trust anchor {index} is not a CA certificate")]
    TrustAnchorNotCa {
        /// The index of the anchor among those given.
        index: usize,
    },
    /// A trust anchor is a CA certificate with an ML-DSA key whose `keyUsage` asserts
    /// `keyEncipherment`, `dataEncipherment`, `keyAgreement`, `encipherOnly` or `decipherOnly`,
    /// which RFC 9881 §5 forbids for such a key. Only with the `ml-dsa` feature: without it no
    /// key is used as an ML-DSA key.
    #[error("trust anchor {index} has an ML-DSA key and a key usage RFC 9881 forbids for it")]
    TrustAnchorKeyUsage {
        /// The index of the anchor among those given.
        index: usize,
    },
    /// A pinned certificate is a CA certificate: its `basicConstraints` say `cA`.
    #[error("pinned certificate {index} is a CA certificate")]
    PinnedCa {
        /// The index of the certificate among those given.
        index: usize,
    },
    /// A pinned certificate has a `keyUsage` extension that does not allow signing a token,
    /// as [`KeyUsage`](Self::KeyUsage) has it for the first certificate of a chain.
    #[error("pinned certificate {index} has a key usage that does not allow signing a token")]
    PinnedKeyUsage {
        /// The index of the certificate among those given.
        index: usize,
    },
    /// A pinned certificate's key is of a kind no JWS algorithm of this crate uses, or does
    /// not decode: the source is the [`UnsupportedKey`](Self::UnsupportedKey) or
    /// [`InvalidKey`](Self::InvalidKey) the first certificate of a chain would have.
    #[error(
        "pinned certificate {index} has a key that is unsupported or does not decode: {source}"
    )]
    PinnedKey {
        /// The index of the certificate among those given.
        index: usize,
        /// Why the key is refused.
        #[source]
        source: Box<X509Error>,
    },
    /// The first certificate has a `keyUsage` extension that does not allow signing a token:
    /// it has neither `digitalSignature` nor `nonRepudiation`, or asserts `keyCertSign`, or
    /// asserts a usage RFC 9881 §5 forbids for its ML-DSA key.
    #[error("the signing certificate's key usage does not allow signing a token")]
    KeyUsage,
    /// The first certificate's key is of a kind no JWS algorithm of this crate uses, or an
    /// ML-DSA key without the `ml-dsa` feature.
    #[error("unsupported certificate key: {0}")]
    UnsupportedKey(String),
    /// The first certificate's key does not decode.
    #[error("invalid certificate key: {0}")]
    InvalidKey(String),
    /// A value of an `aki` trusted authorities query is not base64url (OID4VP §6.1.1.1).
    #[error("Authority Key Identifier {index} is not base64url")]
    InvalidKeyIdentifier {
        /// The index of the value among those given.
        index: usize,
    },
}

impl X509Error {
    /// [`InvalidCertificate`](Self::InvalidCertificate) for the certificate at `index`.
    fn invalid_certificate<E: Error + Send + Sync + 'static>(index: usize, source: E) -> Self {
        Self::InvalidCertificate {
            index,
            source: Box::new(source),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validity_is_inclusive_at_both_ends() {
        for now in [100, 150, 200] {
            assert!(outside_validity(now, 100, 200).is_none(), "{now}");
        }
        assert!(matches!(
            outside_validity(99, 100, 200),
            Some(webpki::Error::CertNotValidYet { .. })
        ));
        assert!(matches!(
            outside_validity(201, 100, 200),
            Some(webpki::Error::CertExpired { .. })
        ));
    }

    /// A CA reissued with the same name and key is one trust anchor when its name
    /// constraints are the same, and the validity of either certificate is the anchor's. With
    /// other constraints it is another anchor: an expired certificate without constraints is
    /// not valid again because a constrained one with its name and key is.
    #[test]
    fn anchor_validity_is_that_of_the_anchor_the_path_was_verified_under() {
        use rustls_pki_types::Der;

        let anchor = |constraints: Option<&'static [u8]>| TrustAnchor {
            subject: Der::from_slice(b"subject"),
            subject_public_key_info: Der::from_slice(b"key"),
            name_constraints: constraints.map(Der::from_slice),
        };
        let valid = |not_before, not_after| Anchor {
            der: CertificateDer::from(Vec::new()),
            not_before,
            not_after,
        };
        let (unconstrained, constrained) = (anchor(None), anchor(Some(b"allowed.example")));
        let (expired, current) = (valid(100, 200), valid(150, 300));
        let now = 250;

        let configured = [(&unconstrained, &expired), (&constrained, &current)];
        assert!(matches!(
            anchor_validity(&unconstrained, configured, now),
            Err(webpki::Error::CertExpired { .. })
        ));
        assert!(anchor_validity(&constrained, configured, now).is_ok());

        // The same anchor twice: the certificate that is valid decides, in either order.
        for configured in [
            [(&unconstrained, &expired), (&unconstrained, &current)],
            [(&unconstrained, &current), (&unconstrained, &expired)],
        ] {
            let valid = anchor_validity(&unconstrained, configured, now).unwrap();
            assert_eq!((valid.not_before, valid.not_after), (150, 300));
        }
        // An anchor that is not configured, by its name or by its key.
        let other = TrustAnchor {
            subject: Der::from_slice(b"other"),
            ..anchor(None)
        };
        assert!(matches!(
            anchor_validity(&other, configured, now),
            Err(webpki::Error::UnknownIssuer)
        ));
    }

    /// A certificate with the names `dns_names` and `uris`, and the key usage `usage`.
    fn certificate(dns_names: &[&str], uris: &[&str], usage: Option<Usage>) -> X509Certificate {
        X509Certificate {
            der: Vec::new(),
            subject: "CN=example".to_owned(),
            subject_der: Vec::new(),
            alternative_names: BTreeSet::new(),
            issuer: "CN=ca".to_owned(),
            issuer_der: Vec::new(),
            issuance: Issuance::Other,
            ca: false,
            dns_names: dns_names.iter().map(|&name| name.to_owned()).collect(),
            uris: uris.iter().map(|&uri| uri.to_owned()).collect(),
            not_before: 0,
            not_after: 0,
            subject_key_identifier: None,
            authority_key_identifier: None,
            key_usage: usage,
            public_key: Vec::new(),
            key_usage_fits_key: true,
        }
    }

    /// An `iss` binds only as a URL every parser reads the same way.
    #[test]
    fn binds_only_canonical_https_urls() {
        let named = certificate(&["issuer.example", "xn--mnchen-3ya.example"], &[], None);
        for bound in [
            "https://issuer.example",
            "https://issuer.example/",
            "https://issuer.example/tenant/1",
            "https://issuer.example:8443/tenant/",
            "https://xn--mnchen-3ya.example",
        ] {
            assert!(named.binds(bound), "{bound}");
        }
        for unbound in [
            // Another host, however the URL is dressed up.
            "https://victim.example",
            "https://issuer.example.victim.example",
            "https://victim.example@issuer.example",
            "https://victim.example:pw@issuer.example/",
            "https://issuer.example\\@victim.example",
            "https://issuer.example?x=https://victim.example",
            "https://issuer.example/?x=https://victim.example",
            "https://issuer.example#https://victim.example",
            "https://issuer.example/#https://victim.example",
            // The right host, written as a parser would not write it.
            " https://issuer.example",
            "https://issuer.example ",
            "https:issuer.example",
            "https:\\\\issuer.example",
            "https://issuer.exam\tple",
            "https://ISSUER.example",
            "HTTPS://issuer.example",
            "https://issuer.example.",
            "https://issuer.example:443",
            "https://%69ssuer.example",
            "https://\u{ff49}ssuer.example",
            "https://m\u{fc}nchen.example",
            // Not an `https` URL at all.
            "http://issuer.example",
            "issuer.example",
            "did:web:issuer.example",
            "",
        ] {
            assert!(!named.binds(unbound), "{unbound:?}");
        }
        // An IP address written as a DNS name binds no way of writing that address.
        let address = certificate(&["192.168.1.1"], &[], None);
        for unbound in [
            "https://192.168.1.1",
            "https://0xc0.0xa8.1.1",
            "https://3232235777",
        ] {
            assert!(!address.binds(unbound), "{unbound}");
        }
        // Wildcards bind nothing, and neither does an empty name.
        let wild = certificate(&["*.issuer.example", "*", ""], &[], None);
        for unbound in [
            "https://a.issuer.example",
            "https://*.issuer.example",
            "https://",
        ] {
            assert!(!wild.binds(unbound), "{unbound}");
        }
    }

    /// A URI name binds nothing: name constraints on DNS names do not reach it. An `https`
    /// URL the certificate also has as a URI name is bound by the DNS name of its host alone.
    #[test]
    fn uri_names_bind_nothing() {
        let uris = [
            "https://victim.example",
            "did:web:victim.example",
            "https://issuer.example/tenant",
            "",
        ];
        let without_dns_names = certificate(&[], &uris, None);
        for uri in uris {
            assert!(!without_dns_names.binds(uri), "{uri:?}");
        }
        let with_dns_name = certificate(&["issuer.example"], &uris, None);
        assert!(with_dns_name.binds("https://issuer.example/tenant"));
        for unbound in ["https://victim.example", "did:web:victim.example", ""] {
            assert!(!with_dns_name.binds(unbound), "{unbound:?}");
        }
    }

    /// RFC 5280 §4.2.1.3: `digitalSignature` and `nonRepudiation` are for signatures "other
    /// than signatures on certificates", `keyCertSign` for those on certificates.
    #[test]
    fn key_usage_decides_what_a_key_signs() {
        let usage = |digital_signature, non_repudiation, key_cert_sign| {
            Some(Usage {
                digital_signature,
                non_repudiation,
                key_cert_sign,
            })
        };
        let leaf = |usage| certificate(&[], &[], usage);
        for signs in [
            None,
            usage(true, false, false),
            usage(false, true, false),
            usage(true, true, false),
        ] {
            assert!(leaf(signs).may_sign_tokens(), "{signs:?}");
        }
        for refused in [
            usage(false, false, false),
            usage(true, false, true),
            usage(false, true, true),
            usage(false, false, true),
        ] {
            assert!(!leaf(refused).may_sign_tokens(), "{refused:?}");
        }

        let ca = |usage| X509Certificate {
            ca: true,
            ..certificate(&[], &[], usage)
        };
        assert!(ca(None).may_issue());
        assert!(ca(usage(false, false, true)).may_issue());
        assert!(ca(usage(true, false, true)).may_issue());
        assert!(!ca(usage(true, false, false)).may_issue());
        // Without `cA`, `keyCertSign` is not enough.
        assert!(!leaf(usage(false, false, true)).may_issue());
        assert!(!leaf(None).may_issue());
    }

    /// A `keyUsage` the key may not have (RFC 9881 §5) lets it sign neither tokens nor
    /// certificates, whatever else it asserts, and no `keyUsage` at all is not one.
    #[test]
    fn key_usage_must_fit_the_key() {
        let signs = Some(Usage {
            digital_signature: true,
            non_repudiation: false,
            key_cert_sign: false,
        });
        let issues = Some(Usage {
            digital_signature: false,
            non_repudiation: false,
            key_cert_sign: true,
        });
        let with = |key_usage_fits_key, ca, usage| X509Certificate {
            ca,
            key_usage_fits_key,
            ..certificate(&[], &[], usage)
        };
        assert!(with(true, false, signs).may_sign_tokens());
        assert!(with(true, true, issues).may_issue());
        assert!(!with(false, false, signs).may_sign_tokens());
        assert!(!with(false, true, issues).may_issue());
        // It is a CA certificate all the same: what is wrong with it is its key usage.
        assert!(with(false, true, issues).is_ca_certificate());
        assert!(!with(true, false, issues).is_ca_certificate());
    }

    /// The algorithm identifiers of RFC 9881 §2, as `rustls-webpki` compares them: the DER
    /// encoding of the OID this module reads a key by, and nothing else.
    #[cfg(feature = "ml-dsa")]
    #[test]
    fn ml_dsa_signatures_are_named_by_the_oid_alone() {
        use x509_cert::der::asn1::ObjectIdentifier;

        let sets = [
            ParameterSet::MlDsa44,
            ParameterSet::MlDsa65,
            ParameterSet::MlDsa87,
        ];
        for ((signature, oid), set) in ML_DSA_SIGNATURES.iter().zip(ML_DSA).zip(sets) {
            let oid = ObjectIdentifier::new(oid).unwrap().to_der().unwrap();
            assert_eq!(signature.set, set);
            assert_eq!(signature.public_key_alg_id().as_ref(), oid);
            assert_eq!(signature.signature_alg_id().as_ref(), oid);
        }
    }

    /// The algorithms a path is verified with, by what `rustls-webpki` selects one with: the
    /// algorithm identifier of the issuer's key and that of the signature. They are the ones
    /// the type documentation names and no others, so neither a backend the build enables in
    /// `rustls-webpki` nor a new version of it changes what a resolver accepts.
    #[test]
    fn signature_algorithms_are_the_named_ones() {
        use x509_cert::der::asn1::ObjectIdentifier;

        let oid = |dotted: &str| ObjectIdentifier::new(dotted).unwrap().to_der().unwrap();
        let null = [0x05, 0x00];
        let ec = |curve: &str| [oid(EC_PUBLIC_KEY), oid(curve)].concat();
        let rsa = [&oid(RSA_ENCRYPTION)[..], &null].concat();
        // `ecdsa-with-SHA256` and `ecdsa-with-SHA384` (RFC 5758 §3.2).
        let (ecdsa_sha256, ecdsa_sha384) = (oid("1.2.840.10045.4.3.2"), oid("1.2.840.10045.4.3.3"));
        // `sha256WithRSAEncryption`, `sha384WithRSAEncryption` and `sha512WithRSAEncryption`
        // (RFC 4055 §5), whose parameters are NULL, or absent as some CAs write them.
        let pkcs1 = |arc: u8| oid(&format!("1.2.840.113549.1.1.{arc}"));
        let pkcs1_null = |arc: u8| [&pkcs1(arc)[..], &null].concat();
        // `id-RSASSA-PSS` with the hash, MGF1 with the same hash, and a salt as long as the
        // hash (RFC 4055 §3.1), under an `rsaEncryption` key.
        let pss = |hash: &str, salt: u8| {
            let hash = tlv(0x30, &[&oid(hash)[..], &null].concat());
            let mgf1 = tlv(0x30, &[oid("1.2.840.113549.1.1.8"), hash.clone()].concat());
            let parameters = [
                tlv(0xa0, &hash),
                tlv(0xa1, &mgf1),
                tlv(0xa2, &[0x02, 0x01, salt]),
            ];
            [
                oid("1.2.840.113549.1.1.10"),
                tlv(0x30, &parameters.concat()),
            ]
            .concat()
        };
        let (sha256, sha384, sha512) = (
            "2.16.840.1.101.3.4.2.1",
            "2.16.840.1.101.3.4.2.2",
            "2.16.840.1.101.3.4.2.3",
        );
        #[cfg_attr(
            not(feature = "ml-dsa"),
            expect(
                unused_mut,
                reason = "the ML-DSA algorithms are added with their feature"
            )
        )]
        let mut named = vec![
            (ec(SECP256R1), ecdsa_sha256.clone()),
            (ec(SECP256R1), ecdsa_sha384.clone()),
            (ec(SECP384R1), ecdsa_sha256),
            (ec(SECP384R1), ecdsa_sha384),
            (oid(ED25519), oid(ED25519)),
            (rsa.clone(), pkcs1_null(11)),
            (rsa.clone(), pkcs1_null(12)),
            (rsa.clone(), pkcs1_null(13)),
            (rsa.clone(), pkcs1(11)),
            (rsa.clone(), pkcs1(12)),
            (rsa.clone(), pkcs1(13)),
            // SHA-384 once more, by the algorithm that asks for a key of 3072 bits: the two
            // differ in the keys they take, not in their identifiers.
            (rsa.clone(), pkcs1_null(12)),
            (rsa.clone(), pss(sha256, 32)),
            (rsa.clone(), pss(sha384, 48)),
            (rsa, pss(sha512, 64)),
        ];
        #[cfg(feature = "ml-dsa")]
        named.extend(ML_DSA.map(|ml_dsa| (oid(ml_dsa), oid(ml_dsa))));

        let passed: Vec<(Vec<u8>, Vec<u8>)> = SIGNATURE_ALGORITHMS
            .iter()
            .map(|algorithm| {
                (
                    algorithm.public_key_alg_id().as_ref().to_vec(),
                    algorithm.signature_alg_id().as_ref().to_vec(),
                )
            })
            .collect();
        assert_eq!(passed, named);
    }

    /// RFC 9881 Appendix C.3 through what the resolver hands `rustls-webpki`: the signature
    /// of each example certificate, which the RFC's authors made, verifies under the key the
    /// certificate certifies with the one algorithm its identifiers select, and with no other.
    #[cfg(feature = "ml-dsa")]
    #[test]
    fn rfc9881_example_certificates_verify_as_certificate_signatures() {
        let certificates = [
            include_str!("../../tests/vectors/rfc9881/ml_dsa_44_certificate.pem"),
            include_str!("../../tests/vectors/rfc9881/ml_dsa_65_certificate.pem"),
            include_str!("../../tests/vectors/rfc9881/ml_dsa_87_certificate.pem"),
        ];
        for (pem, own) in certificates.iter().zip(&ML_DSA_SIGNATURES) {
            let der = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
            let certificate = Certificate::from_der(&der).unwrap();
            let tbs = certificate.tbs_certificate();
            let message = tbs.to_der().unwrap();
            let key = tbs.subject_public_key_info().subject_public_key.raw_bytes();
            let signature = certificate.signature().raw_bytes();
            // As `rustls-webpki` compares them: the content of each `AlgorithmIdentifier`.
            let content = |identifier: Vec<u8>| identifier[2..].to_vec();
            let signature_algorithm = content(certificate.signature_algorithm().to_der().unwrap());
            let key_algorithm = content(tbs.subject_public_key_info().algorithm.to_der().unwrap());

            let selected: Vec<_> = SIGNATURE_ALGORITHMS
                .iter()
                .filter(|algorithm| {
                    algorithm.signature_alg_id().as_ref() == signature_algorithm
                        && algorithm.public_key_alg_id().as_ref() == key_algorithm
                })
                .collect();
            assert_eq!(selected.len(), 1);
            assert_eq!(selected[0].signature_alg_id(), own.signature_alg_id());
            assert!(
                selected[0]
                    .verify_signature(key, &message, signature)
                    .is_ok()
            );

            // Not over another certificate, and not as a signature of another parameter set.
            let mut other = message.clone();
            *other.last_mut().unwrap() ^= 1;
            assert!(own.verify_signature(key, &other, signature).is_err());
            for wrong in ML_DSA_SIGNATURES
                .iter()
                .filter(|wrong| wrong.set != own.set)
            {
                assert!(wrong.verify_signature(key, &message, signature).is_err());
            }
        }
    }

    /// A DER TLV.
    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = body.len().to_be_bytes();
        let first = len.iter().position(|&b| b != 0).unwrap_or(len.len() - 1);
        if body.len() >= 0x80 {
            out.push(0x80 | u8::try_from(len.len() - first).unwrap());
        }
        out.extend(&len[first..]);
        out.extend(body);
        out
    }

    /// The `SubjectPublicKeyInfo` of the RSA key with `modulus` and exponent 65537
    /// (RFC 3279 §2.3.1).
    fn rsa_spki(modulus: &[u8]) -> Vec<u8> {
        let mut key = tlv(0x02, modulus);
        key.extend([0x02, 0x03, 0x01, 0x00, 0x01]);
        let mut bits = vec![0x00];
        bits.extend(tlv(0x30, &key));
        let mut spki = tlv(
            0x30,
            &[
                0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
            ],
        );
        spki.extend(tlv(0x03, &bits));
        tlv(0x30, &spki)
    }

    /// RSA keys are counted by the bits of their modulus, not its octets: 2047 bits fall short
    /// of the minimum, 2048 bits meet it.
    #[test]
    fn rsa_keys_shorter_than_2048_bits_are_refused() {
        let mut short = vec![0x7f];
        short.extend([0xff; 255]);
        assert!(matches!(
            jwk_from_spki(&rsa_spki(&short)),
            Err(X509Error::UnsupportedKey(reason)) if reason == "RSA key of 2047 bits, shorter than 2048"
        ));

        // A modulus with its top bit set takes a leading zero octet as an INTEGER.
        let mut long = vec![0x00];
        long.extend([0xff; 256]);
        let jwk = jwk_from_spki(&rsa_spki(&long)).unwrap();
        assert_eq!(jwk.rsa_public_components().unwrap().0, [0xff; 256]);
    }

    /// The Ed25519 public key of RFC 8410 §10.1.
    #[test]
    fn reads_an_ed25519_key() {
        let spki = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=",
        )
        .unwrap();
        let jwk = serde_json::to_value(jwk_from_spki(&spki).unwrap()).unwrap();
        assert_eq!(
            jwk,
            serde_json::json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "x": "Gb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE"
            })
        );
    }

    /// The base point `G` of secp256k1 (SEC 2 §2.4.1), as an uncompressed point.
    #[cfg(feature = "secp256k1")]
    #[test]
    fn reads_a_secp256k1_key() {
        const X: [u8; 32] = [
            0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87,
            0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b,
            0x16, 0xf8, 0x17, 0x98,
        ];
        const Y: [u8; 32] = [
            0x48, 0x3a, 0xda, 0x77, 0x26, 0xa3, 0xc4, 0x65, 0x5d, 0xa4, 0xfb, 0xfc, 0x0e, 0x11,
            0x08, 0xa8, 0xfd, 0x17, 0xb4, 0x48, 0xa6, 0x85, 0x54, 0x19, 0x9c, 0x47, 0xd0, 0x8f,
            0xfb, 0x10, 0xd4, 0xb8,
        ];
        // id-ecPublicKey with the named curve secp256k1 (RFC 5480 §2.1.1).
        let mut spki = tlv(
            0x30,
            &[
                0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04,
                0x00, 0x0a,
            ],
        );
        spki.extend(tlv(0x03, &[&[0x00, 0x04][..], &X, &Y].concat()));
        let jwk = serde_json::to_value(jwk_from_spki(&tlv(0x30, &spki)).unwrap()).unwrap();
        assert_eq!(
            (&jwk["kty"], &jwk["crv"]),
            (&serde_json::json!("EC"), &serde_json::json!("secp256k1"))
        );
        assert_eq!(
            (
                base64url::decode(jwk["x"].as_str().unwrap()).unwrap(),
                base64url::decode(jwk["y"].as_str().unwrap()).unwrap()
            ),
            (X.to_vec(), Y.to_vec())
        );
    }

    #[test]
    fn p384_points_are_uncompressed() {
        let mut point = vec![0x04];
        point.extend([0x11; 48]);
        point.extend([0x22; 48]);
        let jwk = serde_json::to_value(p384_jwk(&point).unwrap()).unwrap();
        assert_eq!(jwk["crv"], "P-384");
        assert_eq!(
            base64url::decode(jwk["x"].as_str().unwrap()).unwrap(),
            [0x11; 48]
        );
        assert_eq!(
            base64url::decode(jwk["y"].as_str().unwrap()).unwrap(),
            [0x22; 48]
        );
        // Compressed, truncated, or empty.
        let mut compressed = vec![0x02];
        compressed.extend([0x11; 48]);
        for invalid in [&compressed[..], &point[..96], &[]] {
            assert!(matches!(p384_jwk(invalid), Err(X509Error::InvalidKey(_))));
        }
    }
}
