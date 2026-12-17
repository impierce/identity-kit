//! ML-DSA certificates in an `x5c` chain (RFC 9881): the RFC's example certificates
//! (`tests/rfc9881`), the `rfc9881::` testcases of x509-limbo (`tests/x509-limbo`), and chains
//! issued here with the keys the RFCs publish, for what neither has an example of: paths that
//! mix ML-DSA with other algorithms, and certificates RFC 9881 forbids. The pinning tests
//! (`x509/pinned.rs`) issue their self-signed leaves here too.
//!
//! A certificate issued here is an input, not an oracle: what a test checks is whether the
//! resolver accepts or refuses it as the RFC says. That an ML-DSA signature made elsewhere
//! verifies is shown by the RFC's own certificates, each signed with the key it certifies, and
//! by the x509-limbo testcases, whose paths the resolver validates.

use super::*;

// ---------------------------------------------------------------------------------------------
// DER
// ---------------------------------------------------------------------------------------------

/// A DER element: `tag`, the length of `content`, and `content`.
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut der = vec![tag];
    if let Ok(length @ 0..=0x7f) = u8::try_from(content.len()) {
        der.push(length);
    } else {
        let length = content.len().to_be_bytes();
        let length = &length[length.iter().position(|&octet| octet != 0).unwrap()..];
        der.push(0x80 | u8::try_from(length.len()).unwrap());
        der.extend(length);
    }
    der.extend(content);
    der
}

fn sequence(elements: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &elements.concat())
}

fn oid(dotted: &str) -> Vec<u8> {
    let arcs: Vec<u32> = dotted.split('.').map(|arc| arc.parse().unwrap()).collect();
    let mut content = vec![u8::try_from(arcs[0] * 40 + arcs[1]).unwrap()];
    for &arc in &arcs[2..] {
        // Base 128, the most significant group first, every group but the last marked.
        let mut groups = vec![u8::try_from(arc & 0x7f).unwrap()];
        let mut rest = arc >> 7;
        while rest != 0 {
            groups.push(0x80 | u8::try_from(rest & 0x7f).unwrap());
            rest >>= 7;
        }
        content.extend(groups.into_iter().rev());
    }
    tlv(0x06, &content)
}

/// A BIT STRING of whole octets.
fn bit_string(octets: &[u8]) -> Vec<u8> {
    tlv(0x03, &[&[0], octets].concat())
}

/// An `AlgorithmIdentifier` with no parameters.
fn algorithm(dotted: &str) -> Vec<u8> {
    sequence(&[&oid(dotted)])
}

/// An `AlgorithmIdentifier` whose parameters are NULL.
#[cfg(feature = "ml-dsa")]
fn algorithm_with_null(dotted: &str) -> Vec<u8> {
    sequence(&[&oid(dotted), &[0x05, 0x00]])
}

/// The elements of a constructed DER element, each with its tag and length.
fn elements(der: &[u8]) -> Vec<&[u8]> {
    let mut rest = content(der);
    let mut elements = Vec::new();
    while !rest.is_empty() {
        let (element, after) = rest.split_at(element_length(rest));
        elements.push(element);
        rest = after;
    }
    elements
}

/// The lengths of the tag and length octets and of the content of the element `der` starts
/// with.
fn lengths(der: &[u8]) -> (usize, usize) {
    match der[1] {
        short @ 0..=0x7f => (2, usize::from(short)),
        long => {
            let octets = usize::from(long & 0x7f);
            let length = der[2..2 + octets]
                .iter()
                .fold(0, |length, &octet| (length << 8) | usize::from(octet));
            (2 + octets, length)
        }
    }
}

fn element_length(der: &[u8]) -> usize {
    let (header, content) = lengths(der);
    header + content
}

/// The content of the DER element that `der` is.
fn content(der: &[u8]) -> &[u8] {
    assert_eq!(der.len(), element_length(der));
    &der[lengths(der).0..]
}

/// The octets of a BIT STRING of whole octets.
#[cfg(feature = "ml-dsa")]
fn bits(bit_string: &[u8]) -> &[u8] {
    let content = content(bit_string);
    assert_eq!((bit_string[0], content[0]), (0x03, 0));
    &content[1..]
}

/// The `subject` and the `subjectPublicKeyInfo` of a certificate.
fn subject_and_key(certificate: &[u8]) -> (&[u8], &[u8]) {
    let tbs = elements(elements(certificate)[0]);
    (tbs[5], tbs[6])
}

// ---------------------------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------------------------

/// `id-ml-dsa-44`, `id-ml-dsa-65` and `id-ml-dsa-87` (RFC 9881 §2).
const ML_DSA_44: &str = "2.16.840.1.101.3.4.3.17";
const ML_DSA_65: &str = "2.16.840.1.101.3.4.3.18";
const ML_DSA_87: &str = "2.16.840.1.101.3.4.3.19";
/// `id-hash-ml-dsa-44-with-sha512` (FIPS 204 §5.4, RFC 9881 §8.3).
#[cfg(feature = "ml-dsa")]
const HASH_ML_DSA_44: &str = "2.16.840.1.101.3.4.3.32";
/// `ecdsa-with-SHA256` (RFC 5758 §3.2).
const ECDSA_WITH_SHA256: &str = "1.2.840.10045.4.3.2";
/// `id-Ed25519` (RFC 8410 §3).
const ED25519: &str = "1.3.101.112";

/// The keys of the certificates issued here, each one a specification publishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Key {
    /// RFC 7515 Appendix A.3.
    P256,
    /// RFC 8037 Appendix A.1.
    Ed25519,
    /// RFC 9881 Appendix C: the keys of the seed `000102…1f`, one for each parameter set.
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

#[cfg(feature = "ml-dsa")]
const ML_DSA_KEYS: [Key; 3] = [Key::MlDsa44, Key::MlDsa65, Key::MlDsa87];

impl Key {
    /// The `SubjectPublicKeyInfo`; of an ML-DSA key, the one of RFC 9881 Appendix C.2.
    fn spki(self) -> Vec<u8> {
        match self {
            Self::P256 => {
                let point = [
                    &[0x04][..],
                    &common::decode(common::RFC7515_A3_X),
                    &common::decode(common::RFC7515_A3_Y),
                ]
                .concat();
                // `id-ecPublicKey` with the curve `secp256r1` (RFC 5480 §2.1.1).
                let algorithm = sequence(&[&oid("1.2.840.10045.2.1"), &oid("1.2.840.10045.3.1.7")]);
                sequence(&[&algorithm, &bit_string(&point)])
            }
            Self::Ed25519 => sequence(&[
                &algorithm(ED25519),
                &bit_string(&common::decode(common::RFC8037_X)),
            ]),
            Self::MlDsa44 => der(include_str!("../rfc9881/ml_dsa_44.pem")),
            Self::MlDsa65 => der(include_str!("../rfc9881/ml_dsa_65.pem")),
            Self::MlDsa87 => der(include_str!("../rfc9881/ml_dsa_87.pem")),
        }
    }

    fn is_ml_dsa(self) -> bool {
        matches!(self, Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87)
    }

    /// The identifier of this key's signature algorithm, which for ML-DSA is the key's too.
    fn oid(self) -> &'static str {
        match self {
            Self::P256 => ECDSA_WITH_SHA256,
            Self::Ed25519 => ED25519,
            Self::MlDsa44 => ML_DSA_44,
            Self::MlDsa65 => ML_DSA_65,
            Self::MlDsa87 => ML_DSA_87,
        }
    }

    /// The JWS algorithm of an ML-DSA key.
    #[cfg(feature = "ml-dsa")]
    fn alg(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
            Self::P256 | Self::Ed25519 => panic!("{self:?} is not an ML-DSA key"),
        }
    }

    /// A signature over `message` as a certificate carries it.
    fn sign(self, message: &[u8]) -> Vec<u8> {
        match self {
            Self::P256 => {
                use p256::ecdsa::signature::Signer as _;
                let signature: p256::ecdsa::Signature = Es256Signer::rfc7515_a3().key.sign(message);
                signature.to_der().as_bytes().to_vec()
            }
            Self::Ed25519 => {
                use ed25519_dalek::Signer as _;
                let key = common::Ed25519Signer::rfc8037().key;
                key.sign(message).to_bytes().to_vec()
            }
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa44 => self.sign_as::<ml_dsa::MlDsa44>(message),
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa65 => self.sign_as::<ml_dsa::MlDsa65>(message),
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa87 => self.sign_as::<ml_dsa::MlDsa87>(message),
            #[cfg(not(feature = "ml-dsa"))]
            Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87 => {
                panic!("signing with {self:?} needs the `ml-dsa` feature")
            }
        }
    }

    /// Pure ML-DSA with the empty context string (RFC 9881 §3), with the key of the seed of
    /// RFC 9881 Appendix C.1, checked against the public key Appendix C.2 gives for it.
    #[cfg(feature = "ml-dsa")]
    fn sign_as<P: ml_dsa::MlDsaParams>(self, message: &[u8]) -> Vec<u8> {
        let seed: [u8; 32] = core::array::from_fn(|index| u8::try_from(index).unwrap());
        sign_with_seed::<P>(&seed, bits(elements(&self.spki())[1]), message)
    }
}

/// A pure ML-DSA signature over `message` with the key of `seed`, whose public key is `public`.
#[cfg(feature = "ml-dsa")]
fn sign_with_seed<P: ml_dsa::MlDsaParams>(
    seed: &[u8; 32],
    public: &[u8],
    message: &[u8],
) -> Vec<u8> {
    let key = ml_dsa::SigningKey::<P>::from_seed(seed.into());
    let key = key.expanded_key();
    assert_eq!(key.verifying_key().encode().as_slice(), public);
    key.sign_deterministic(message, &[])
        .unwrap()
        .encode()
        .to_vec()
}

// ---------------------------------------------------------------------------------------------
// Certificates
// ---------------------------------------------------------------------------------------------

/// The bits of a `keyUsage` extension (RFC 5280 §4.2.1.3).
pub(crate) const DIGITAL_SIGNATURE: u8 = 0;
const NON_REPUDIATION: u8 = 1;
pub(crate) const KEY_ENCIPHERMENT: u8 = 2;
const DATA_ENCIPHERMENT: u8 = 3;
const KEY_AGREEMENT: u8 = 4;
const KEY_CERT_SIGN: u8 = 5;
const CRL_SIGN: u8 = 6;
const ENCIPHER_ONLY: u8 = 7;
const DECIPHER_ONLY: u8 = 8;
/// The usages an ML-DSA key cannot have (RFC 9881 §5).
const NOT_FOR_ML_DSA: [u8; 5] = [
    KEY_ENCIPHERMENT,
    DATA_ENCIPHERMENT,
    KEY_AGREEMENT,
    ENCIPHER_ONLY,
    DECIPHER_ONLY,
];

/// A name with the common name `common_name` alone.
fn name(common_name: &str) -> Vec<u8> {
    let attribute = sequence(&[&oid("2.5.4.3"), &tlv(0x0c, common_name.as_bytes())]);
    sequence(&[&tlv(0x31, &attribute)])
}

/// An extension, critical or not, with the DER `value`.
fn extension(dotted: &str, critical: bool, value: &[u8]) -> Vec<u8> {
    extension_written(dotted, critical, false, value)
}

/// An extension, critical or not, with the DER `value`; a non-critical one with an explicit
/// `critical FALSE` when `explicit`, which DER leaves out as the default (X.690 §11.5).
fn extension_written(dotted: &str, critical: bool, explicit: bool, value: &[u8]) -> Vec<u8> {
    let critical = match (critical, explicit) {
        (true, _) => vec![0x01, 0x01, 0xff],
        (false, true) => vec![0x01, 0x01, 0x00],
        (false, false) => Vec::new(),
    };
    sequence(&[&oid(dotted), &critical, &tlv(0x04, value)])
}

/// Who issues a certificate: a name, and the key that signs.
#[derive(Debug, Clone)]
pub(crate) struct Issuer {
    name: Vec<u8>,
    key: Key,
}

impl Issuer {
    pub(crate) fn named(common_name: &str, key: Key) -> Self {
        Self {
            name: name(common_name),
            key,
        }
    }

    /// The self-signed CA certificate of this issuer.
    fn root(&self) -> Vec<u8> {
        self.ca().issued_by(self)
    }

    /// What a CA certificate of this issuer says.
    fn ca(&self) -> Subject {
        Subject {
            name: self.name.clone(),
            spki: self.key.spki(),
            ca: true,
            key_usage: vec![(true, named_bits(&[KEY_CERT_SIGN, CRL_SIGN]))],
            dns_name: None,
            explicit_non_critical: false,
        }
    }
}

/// What a certificate says of its subject.
#[derive(Debug, Clone)]
pub(crate) struct Subject {
    name: Vec<u8>,
    spki: Vec<u8>,
    ca: bool,
    /// The `keyUsage` extensions, of which a certificate has at most one: whether each is
    /// critical, and its value.
    key_usage: Vec<(bool, Vec<u8>)>,
    dns_name: Option<&'static str>,
    /// Whether a non-critical extension says so with an explicit `critical FALSE`.
    explicit_non_critical: bool,
}

impl Subject {
    /// `CN=example.com` with the DNS name `example.com`, whose key signs tokens.
    pub(crate) fn leaf(key: Key) -> Self {
        Self {
            name: name("example.com"),
            spki: key.spki(),
            ca: false,
            key_usage: vec![(true, named_bits(&[DIGITAL_SIGNATURE]))],
            dns_name: Some("example.com"),
            explicit_non_critical: false,
        }
    }

    /// With an explicit `critical FALSE` in each non-critical extension: BER, not DER, which
    /// `x509-cert` and `rustls-webpki` read all the same.
    fn with_explicit_non_critical(mut self) -> Self {
        self.explicit_non_critical = true;
        self
    }

    /// With a critical `keyUsage` extension asserting `bits`, or with none.
    pub(crate) fn with_key_usage(self, bits: Option<&[u8]>) -> Self {
        let extension = bits.map(|bits| (true, named_bits(bits)));
        self.with_key_usage_extensions(extension)
    }

    /// With the `keyUsage` extensions `extensions`: whether each is critical, and its value
    /// as it is written, DER or not.
    fn with_key_usage_extensions(
        mut self,
        extensions: impl IntoIterator<Item = (bool, Vec<u8>)>,
    ) -> Self {
        self.key_usage = extensions.into_iter().collect();
        self
    }

    #[cfg(feature = "ml-dsa")]
    fn with_spki(mut self, spki: Vec<u8>) -> Self {
        self.spki = spki;
        self
    }

    /// The certificate `issuer` signs for this subject.
    pub(crate) fn issued_by(&self, issuer: &Issuer) -> Vec<u8> {
        let algorithm = algorithm(issuer.key.oid());
        let tbs = self.tbs(&issuer.name, &algorithm);
        certificate(&tbs, &algorithm, &issuer.key.sign(&tbs))
    }

    /// The `TBSCertificate` of a certificate issued by `issuer` and signed with
    /// `signature_algorithm`, valid from 2020 to 2040.
    fn tbs(&self, issuer: &[u8], signature_algorithm: &[u8]) -> Vec<u8> {
        let mut extensions = Vec::new();
        if self.ca {
            extensions.push(extension(
                "2.5.29.19",
                true,
                &sequence(&[&[0x01, 0x01, 0xff]]),
            ));
        }
        for (critical, value) in &self.key_usage {
            extensions.push(extension("2.5.29.15", *critical, value));
        }
        if let Some(dns_name) = self.dns_name {
            let names = sequence(&[&tlv(0x82, dns_name.as_bytes())]);
            extensions.push(extension_written(
                "2.5.29.17",
                false,
                self.explicit_non_critical,
                &names,
            ));
        }
        let extensions = if extensions.is_empty() {
            Vec::new()
        } else {
            tlv(0xa3, &tlv(0x30, &extensions.concat()))
        };
        let validity = sequence(&[&tlv(0x17, b"200101000000Z"), &tlv(0x17, b"400101000000Z")]);
        sequence(&[
            // Version 3, and a serial number.
            &tlv(0xa0, &[0x02, 0x01, 0x02]),
            &[0x02, 0x01, 0x01],
            signature_algorithm,
            issuer,
            &validity,
            &self.name,
            &self.spki,
            &extensions,
        ])
    }
}

/// A BIT STRING with the named bits `bits` set, without trailing zero bits as DER requires.
fn named_bits(bits: &[u8]) -> Vec<u8> {
    let Some(&last) = bits.iter().max() else {
        return tlv(0x03, &[0]);
    };
    let mut octets = vec![0u8; usize::from(last / 8) + 1];
    for &bit in bits {
        octets[usize::from(bit / 8)] |= 0x80 >> (bit % 8);
    }
    tlv(0x03, &[&[7 - last % 8], &octets[..]].concat())
}

/// A certificate of its three parts.
fn certificate(tbs: &[u8], signature_algorithm: &[u8], signature: &[u8]) -> Vec<u8> {
    sequence(&[tbs, signature_algorithm, &bit_string(signature)])
}

/// What a resolver trusting `anchor` says of `chain`, in 2023.
fn validate(anchor: &[u8], chain: &[Vec<u8>]) -> Result<Jwk, X509Error> {
    X509Resolver::new([anchor.to_vec()])?.validate(chain, DEFAULT_TIME)
}

/// Asserts that path validation refuses `result` for `cause`.
#[track_caller]
fn assert_path_error(result: Result<Jwk, X509Error>, cause: &str) {
    let error = result.unwrap_err();
    assert!(
        matches!(error, X509Error::PathValidation(_)) && error.to_string().contains(cause),
        "{error}, not {cause}"
    );
}

/// The issuers below, and the name of the CA between a root and a leaf.
fn root(key: Key) -> Issuer {
    Issuer::named("Root", key)
}

fn intermediate(key: Key) -> Issuer {
    Issuer::named("Intermediate", key)
}

// ---------------------------------------------------------------------------------------------
// What is here whatever the features
// ---------------------------------------------------------------------------------------------

/// The certificates issued here are certificates: a chain without ML-DSA validates, so a
/// refusal below is not one of how this module writes DER.
#[test]
fn issued_chains_validate() {
    let (root, ca) = (root(Key::Ed25519), intermediate(Key::P256));
    let chain = [
        Subject::leaf(Key::Ed25519).issued_by(&ca),
        ca.ca().issued_by(&root),
    ];
    let key = validate(&root.root(), &chain).unwrap();
    assert_eq!(key, common::Ed25519Signer::rfc8037().public_jwk());

    let leaf = X509Certificate::from_der(&chain[0]).unwrap();
    assert_eq!(leaf.subject(), "CN=example.com");
    assert_eq!(leaf.issuer(), "CN=Intermediate");
    assert_eq!(leaf.dns_names(), ["example.com"]);
    assert!(!leaf.is_ca() && X509Certificate::from_der(&chain[1]).unwrap().is_ca());

    // The key usage is read as written: a CA's does not sign tokens, a leaf's issues nothing.
    let usage = |bits: &[u8]| Subject::leaf(Key::P256).with_key_usage(Some(bits));
    assert!(matches!(
        validate(&root.root(), &[usage(&[KEY_CERT_SIGN]).issued_by(&root)]),
        Err(X509Error::KeyUsage)
    ));
    assert!(
        validate(
            &root.root(),
            &[usage(&[DIGITAL_SIGNATURE, KEY_ENCIPHERMENT]).issued_by(&root)]
        )
        .is_ok()
    );
}

// ---------------------------------------------------------------------------------------------
// The `keyUsage` extension, whatever the key
// ---------------------------------------------------------------------------------------------

/// The keys certificates are issued for below, and whether their `keyUsage` is critical: the
/// keys of other algorithms, and with the `ml-dsa` feature the ML-DSA ones, which the same
/// extension says more about (RFC 9881 §5).
fn certified_keys() -> Vec<(Key, bool)> {
    #[cfg_attr(
        not(feature = "ml-dsa"),
        expect(unused_mut, reason = "the ML-DSA keys are added with their feature")
    )]
    let mut keys = vec![(Key::P256, true), (Key::Ed25519, false)];
    #[cfg(feature = "ml-dsa")]
    keys.extend([
        (Key::MlDsa44, true),
        (Key::MlDsa44, false),
        (Key::MlDsa65, false),
        (Key::MlDsa87, true),
    ]);
    keys
}

/// Every set of the nine bits of a `keyUsage`.
fn key_usages() -> impl Iterator<Item = Vec<u8>> {
    (0u16..1 << 9).map(|set| (0u8..9).filter(|bit| set & (1 << bit) != 0).collect())
}

/// Whether `bits` hold a usage an ML-DSA key cannot have, when `key` is one that is read as
/// an ML-DSA key.
fn unfit_for(key: Key, bits: &[u8]) -> bool {
    cfg!(feature = "ml-dsa")
        && key.is_ml_dsa()
        && bits.iter().any(|bit| NOT_FOR_ML_DSA.contains(bit))
}

/// A leaf that signs itself is self-signed however its `TBSCertificate` is written: its
/// signature is verified over the octets the certificate carries, as path validation verifies
/// one. Written with an explicit `critical FALSE`, the `TBSCertificate` reads, but DER would
/// write it without, so a signature checked over the re-encoding would not verify.
#[test]
fn a_self_signed_leaf_is_found_in_the_octets_it_carries() {
    let own = Issuer::named("example.com", Key::P256);
    let leaf = Subject::leaf(Key::P256)
        .with_explicit_non_critical()
        .issued_by(&own);
    let certificate = X509Certificate::from_der(&leaf).unwrap();
    assert!(certificate.is_self_issued() && certificate.is_self_signed());
    // Under a CA of its own name and key, a path would validate; the rule refuses it first.
    assert!(matches!(
        validate(&own.root(), &[leaf]),
        Err(X509Error::SelfSigned)
    ));
}

/// Each of the 512 key usages on a leaf, critical or not: the key signs a token when the
/// usage has `digitalSignature` or `nonRepudiation` and not `keyCertSign` (RFC 5280
/// §4.2.1.3), and for an ML-DSA key none of the usages RFC 9881 §5 forbids. Nothing else in
/// the extension decides, and whether it is critical does not.
#[test]
fn every_key_usage_of_a_leaf_is_judged_by_its_bits() {
    let authority = root(Key::Ed25519);
    let resolver = X509Resolver::new([authority.root()]).unwrap();
    for (key, critical) in certified_keys() {
        for bits in key_usages() {
            let leaf = Subject::leaf(key)
                .with_key_usage_extensions([(critical, named_bits(&bits))])
                .issued_by(&authority);
            let signs = (bits.contains(&DIGITAL_SIGNATURE) || bits.contains(&NON_REPUDIATION))
                && !bits.contains(&KEY_CERT_SIGN)
                && !unfit_for(key, &bits);
            match resolver.validate(&[leaf], DEFAULT_TIME) {
                Ok(_) => assert!(signs, "{key:?}, critical {critical}: {bits:?} signs"),
                Err(X509Error::KeyUsage) => {
                    assert!(!signs, "{key:?}, critical {critical}: {bits:?} is refused");
                }
                Err(other) => panic!("{key:?}, critical {critical}: {bits:?}: {other}"),
            }
        }
    }
}

/// Each of the 512 key usages on a CA certificate, critical or not, as an intermediate and as
/// a trust anchor: it issues certificates when the usage has `keyCertSign` (RFC 5280
/// §4.2.1.3), and for an ML-DSA key none of the usages RFC 9881 §5 forbids.
#[test]
fn every_key_usage_of_a_ca_is_judged_by_its_bits() {
    let authority = root(Key::Ed25519);
    let resolver = X509Resolver::new([authority.root()]).unwrap();
    for (key, critical) in certified_keys() {
        let ca = intermediate(key);
        let leaf = Subject::leaf(Key::Ed25519).issued_by(&ca);
        for bits in key_usages() {
            let subject = ca
                .ca()
                .with_key_usage_extensions([(critical, named_bits(&bits))]);
            let (is_ca, unfit) = (bits.contains(&KEY_CERT_SIGN), unfit_for(key, &bits));
            let context = format!("{key:?}, critical {critical}: {bits:?}");

            // Every path costs the verification of the leaf under the CA's key, so of the
            // ML-DSA keys one stands for the three here: `key_usage_of_an_ml_dsa_ca` has each.
            if !matches!(key, Key::MlDsa65 | Key::MlDsa87) {
                let chain = [leaf.clone(), subject.issued_by(&authority)];
                match resolver.validate(&chain, DEFAULT_TIME) {
                    Ok(_) => assert!(is_ca && !unfit, "{context} issues"),
                    Err(error @ X509Error::PathValidation(_)) => {
                        assert!(!is_ca || unfit, "{context} is refused");
                        assert!(error.to_string().contains("EndEntityUsedAsCa"), "{error}");
                    }
                    Err(other) => panic!("{context}: {other}"),
                }
            }

            // A trust anchor is not verified, so its signature is whatever.
            let tbs = subject.tbs(&ca.name, &algorithm(ED25519));
            let anchor = certificate(&tbs, &algorithm(ED25519), &[0; 64]);
            match X509Resolver::new([anchor]) {
                Ok(_) => assert!(is_ca && !unfit, "{context} is an anchor"),
                Err(X509Error::TrustAnchorNotCa { index: 0 }) => assert!(!is_ca, "{context}"),
                Err(X509Error::TrustAnchorKeyUsage { index: 0 }) => {
                    assert!(is_ca && unfit, "{context}");
                }
                Err(other) => panic!("{context}: {other}"),
            }
        }
    }
}

/// What a resolver trusting the root says of a leaf, of an intermediate CA and of a trust
/// anchor with the `keyUsage` extensions `leaf` and `ca`, for a certificate with `key`.
struct WithKeyUsage {
    leaf: Result<Jwk, X509Error>,
    intermediate: Result<Jwk, X509Error>,
    anchor: Result<X509Resolver, X509Error>,
}

fn with_key_usage(key: Key, leaf: &[(bool, Vec<u8>)], ca: &[(bool, Vec<u8>)]) -> WithKeyUsage {
    let (authority, issuer) = (root(Key::Ed25519), intermediate(key));
    let resolver = X509Resolver::new([authority.root()]).unwrap();
    let subject = issuer.ca().with_key_usage_extensions(ca.to_vec());
    let certified = Subject::leaf(key)
        .with_key_usage_extensions(leaf.to_vec())
        .issued_by(&authority);
    // Read alone, a certificate is refused as it is in a chain.
    for certificate in [&certified, &subject.issued_by(&authority)] {
        assert_eq!(
            X509Certificate::from_der(certificate).is_err(),
            matches!(
                resolver.validate(std::slice::from_ref(certificate), DEFAULT_TIME),
                Err(X509Error::InvalidCertificate { index: 0, .. })
            )
        );
    }
    let chain = [
        Subject::leaf(Key::Ed25519).issued_by(&issuer),
        subject.issued_by(&authority),
    ];
    let tbs = subject.tbs(&issuer.name, &algorithm(ED25519));
    WithKeyUsage {
        leaf: resolver.validate(&[certified], DEFAULT_TIME),
        intermediate: resolver.validate(&chain, DEFAULT_TIME),
        anchor: X509Resolver::new([certificate(&tbs, &algorithm(ED25519), &[0; 64])]),
    }
}

/// Encodings of a `keyUsage`: the value on a leaf, the value on a CA certificate, and whether
/// they read.
const KEY_USAGE_ENCODINGS: [(&str, &[u8], &[u8], bool); 15] = [
    (
        "DER",
        &[0x03, 0x02, 0x07, 0x80],
        &[0x03, 0x02, 0x02, 0x04],
        true,
    ),
    (
        "trailing zero bits",
        &[0x03, 0x02, 0x00, 0x80],
        &[0x03, 0x02, 0x00, 0x04],
        true,
    ),
    (
        "a trailing zero octet",
        &[0x03, 0x03, 0x00, 0x80, 0x00],
        &[0x03, 0x03, 0x00, 0x04, 0x00],
        true,
    ),
    (
        "a trailing zero octet, shortened to nine bits",
        &[0x03, 0x03, 0x07, 0x80, 0x00],
        &[0x03, 0x03, 0x07, 0x04, 0x00],
        true,
    ),
    (
        "keyCertSign among the unused bits, cRLSign on a CA",
        &[0x03, 0x02, 0x07, 0x84],
        &[0x03, 0x02, 0x02, 0x06],
        false,
    ),
    (
        "keyEncipherment among the unused bits, encipherOnly on a CA",
        &[0x03, 0x02, 0x06, 0xa0],
        &[0x03, 0x02, 0x02, 0x05],
        false,
    ),
    (
        "the last unused bit",
        &[0x03, 0x02, 0x07, 0x81],
        &[0x03, 0x02, 0x01, 0x05],
        false,
    ),
    (
        "a tenth bit among the unused bits",
        &[0x03, 0x03, 0x07, 0x80, 0x40],
        &[0x03, 0x03, 0x07, 0x04, 0x40],
        false,
    ),
    (
        "a tenth bit",
        &[0x03, 0x03, 0x06, 0x80, 0x40],
        &[0x03, 0x03, 0x06, 0x04, 0x40],
        false,
    ),
    (
        "a sixteenth bit",
        &[0x03, 0x03, 0x00, 0x80, 0x01],
        &[0x03, 0x03, 0x00, 0x04, 0x01],
        false,
    ),
    (
        "three octets",
        &[0x03, 0x04, 0x00, 0x80, 0x00, 0x00],
        &[0x03, 0x04, 0x00, 0x04, 0x00, 0x00],
        false,
    ),
    (
        "eight unused bits",
        &[0x03, 0x02, 0x08, 0x80],
        &[0x03, 0x02, 0x08, 0x04],
        false,
    ),
    (
        "unused bits of no octet",
        &[0x03, 0x01, 0x07],
        &[0x03, 0x01, 0x02],
        false,
    ),
    ("no content", &[0x03, 0x00], &[0x03, 0x00], false),
    (
        "an OCTET STRING",
        &[0x04, 0x01, 0x80],
        &[0x04, 0x01, 0x04],
        false,
    ),
];

/// A `keyUsage` is a BIT STRING in DER (RFC 5280 §4.1, X.690 §11.2), and is read as one: a
/// bit set among the unused bits is a usage one decoder sees and another does not, and a bit
/// after `decipherOnly` is a usage RFC 5280 does not define. Neither reads, in a leaf, an
/// intermediate or a trust anchor, critical or not, whatever the key. Trailing zero bits,
/// which DER removes from a named bit list, say nothing, and such an encoding reads as the
/// DER one does.
#[test]
fn key_usage_is_read_as_der() {
    for (key, critical) in certified_keys() {
        for (what, leaf, ca, reads) in KEY_USAGE_ENCODINGS {
            let context = format!("{key:?}, critical {critical}: {what}");
            let result = with_key_usage(
                key,
                &[(critical, leaf.to_vec())],
                &[(critical, ca.to_vec())],
            );
            if reads {
                assert!(result.leaf.is_ok(), "{context}: {:?}", result.leaf);
                assert!(
                    result.intermediate.is_ok(),
                    "{context}: {:?}",
                    result.intermediate
                );
                assert!(result.anchor.is_ok(), "{context}: {:?}", result.anchor);
            } else {
                assert!(
                    matches!(
                        result.leaf,
                        Err(X509Error::InvalidCertificate { index: 0, .. })
                    ),
                    "{context}: {:?}",
                    result.leaf
                );
                assert!(
                    matches!(
                        result.intermediate,
                        Err(X509Error::InvalidCertificate { index: 1, .. })
                    ),
                    "{context}: {:?}",
                    result.intermediate
                );
                assert!(
                    matches!(
                        result.anchor,
                        Err(X509Error::InvalidCertificate { index: 0, .. })
                    ),
                    "{context}: {:?}",
                    result.anchor
                );
            }
        }
        // An encoding with trailing zero bits asserts what its bits assert: `keyCertSign` on a
        // leaf, and none on a CA.
        let leaf = (critical, vec![0x03, 0x03, 0x00, 0x84, 0x00]);
        let ca = (critical, vec![0x03, 0x03, 0x00, 0x80, 0x00]);
        let result = with_key_usage(key, &[leaf], &[ca]);
        assert!(matches!(result.leaf, Err(X509Error::KeyUsage)), "{key:?}");
        assert_path_error(result.intermediate, "EndEntityUsedAsCa");
        assert!(
            matches!(result.anchor, Err(X509Error::TrustAnchorNotCa { index: 0 })),
            "{key:?}"
        );
    }
}

/// A certificate has one `keyUsage` extension at most (RFC 5280 §4.2: "A certificate MUST NOT
/// include more than one instance of a particular extension"): with two, whichever a reader
/// took would decide, so the certificate does not read, whether they agree or not.
#[test]
fn key_usage_occurs_once() {
    let usage = |bits: &[u8]| (true, named_bits(bits));
    for (key, _) in certified_keys() {
        for (first, second) in [
            (
                &[DIGITAL_SIGNATURE][..],
                &[DIGITAL_SIGNATURE, KEY_ENCIPHERMENT][..],
            ),
            (&[DIGITAL_SIGNATURE, KEY_ENCIPHERMENT], &[DIGITAL_SIGNATURE]),
            (&[DIGITAL_SIGNATURE], &[DIGITAL_SIGNATURE]),
        ] {
            let leaf = [usage(first), usage(second)];
            let ca = [
                usage(&[first, &[KEY_CERT_SIGN]].concat()),
                usage(&[second, &[KEY_CERT_SIGN]].concat()),
            ];
            let result = with_key_usage(key, &leaf, &ca);
            assert!(
                matches!(
                    result.leaf,
                    Err(X509Error::InvalidCertificate { index: 0, .. })
                ),
                "{key:?}: {:?}",
                result.leaf
            );
            assert!(
                matches!(
                    result.intermediate,
                    Err(X509Error::InvalidCertificate { index: 1, .. })
                ),
                "{key:?}: {:?}",
                result.intermediate
            );
            assert!(
                matches!(
                    result.anchor,
                    Err(X509Error::InvalidCertificate { index: 0, .. })
                ),
                "{key:?}: {:?}",
                result.anchor
            );
        }
    }
}

fn rfc9881_limbo() -> Vec<Testcase> {
    let limbo: Limbo = serde_json::from_str(include_str!("../x509-limbo/rfc9881.json")).unwrap();
    assert_eq!(limbo.testcases.len(), 6);
    limbo.testcases
}

/// RFC 9881 Appendix C.3, by parameter set.
const RFC9881_CERTIFICATES: [(Key, &str); 3] = [
    (
        Key::MlDsa44,
        include_str!("../vectors/rfc9881/ml_dsa_44_certificate.pem"),
    ),
    (
        Key::MlDsa65,
        include_str!("../vectors/rfc9881/ml_dsa_65_certificate.pem"),
    ),
    (
        Key::MlDsa87,
        include_str!("../vectors/rfc9881/ml_dsa_87_certificate.pem"),
    ),
];

/// RFC 9881 Appendix C.3: the example certificates certify the keys of Appendix C.2, as CA
/// certificates issued to themselves. Reading one needs no feature.
#[test]
fn rfc9881_example_certificates_read_as_ca_certificates() {
    for (key, pem) in RFC9881_CERTIFICATES {
        let certificate = X509Certificate::from_der(&der(pem)).unwrap();
        assert_eq!(certificate.subject(), "CN=LAMPS WG,O=IETF");
        assert!(certificate.is_ca() && certificate.is_self_issued());
        // Signed with ML-DSA by its own key, which only the `ml-dsa` feature verifies.
        assert_eq!(certificate.is_self_signed(), cfg!(feature = "ml-dsa"));
        // 2020-02-03T04:32:10Z to 2040-01-29T04:32:10Z.
        assert_eq!(certificate.not_before(), 1_580_704_330);
        assert_eq!(certificate.not_after(), 2_211_424_330);
        assert_eq!(subject_and_key(certificate.der()).1, key.spki());
    }
}

// ---------------------------------------------------------------------------------------------
// With the `ml-dsa` feature
// ---------------------------------------------------------------------------------------------

#[cfg(feature = "ml-dsa")]
mod enabled {
    use identity_kit::jose::{DefaultVerifier, JwsAlgorithm, JwsVerifier as _, KeyType};

    use super::*;

    /// The `AKP` key of RFC 9881 Appendix C.2 for `key`, as the JOSE module reads it.
    fn akp(key: Key) -> Jwk {
        let jwk = Jwk::from_spki_der(KeyType::Akp, &key.spki()).unwrap();
        assert_eq!(serde_json::to_value(&jwk).unwrap()["alg"], key.alg());
        jwk
    }

    /// RFC 9881 Appendix C.3: each example certificate resolves to the `AKP` key of its
    /// parameter set, and is a trust anchor a chain signed with its key validates under. A
    /// token cannot be signed with the certificate itself, which HAIP forbids.
    #[test]
    fn rfc9881_example_certificates_are_trust_anchors() {
        for (key, pem) in RFC9881_CERTIFICATES {
            let anchor = der(pem);
            let certificate = X509Certificate::from_der(&anchor).unwrap();
            assert_eq!(certificate.public_key().unwrap(), akp(key));
            assert_eq!(
                serde_json::to_value(akp(key)).unwrap()["pub"],
                common::encode(bits(elements(&key.spki())[1]))
            );

            let issuer = Issuer {
                name: subject_and_key(&anchor).0.to_vec(),
                key,
            };
            let leaf = Subject::leaf(Key::P256).issued_by(&issuer);
            assert_eq!(
                validate(&anchor, &[leaf]).unwrap(),
                Es256Signer::rfc7515_a3().public_jwk()
            );
            assert!(matches!(
                validate(&anchor, std::slice::from_ref(&anchor)),
                Err(X509Error::SelfSigned)
            ));
        }
        // The ML-DSA-44 key is also the one RFC 9881 prints octet by octet.
        let printed: Jwk =
            serde_json::from_str(include_str!("../rfc9881/ml_dsa_44_jwk.json")).unwrap();
        assert_eq!(akp(Key::MlDsa44), printed);
    }

    /// RFC 9881 Appendix C.3 and §3: the signature of each example certificate, which the RFC's
    /// authors made, is a pure ML-DSA signature with the empty context string over the
    /// DER-encoded `TBSCertificate`, under the key the certificate certifies. It verifies with
    /// what verifies an ML-DSA JWS, which is what the resolver verifies a certificate with.
    #[test]
    fn rfc9881_example_certificates_are_signed_as_the_rfc_says() {
        for (key, pem) in RFC9881_CERTIFICATES {
            let certificate = der(pem);
            let parts = elements(&certificate);
            let (tbs, signature) = (parts[0], bits(parts[2]));
            assert_eq!(parts[1], algorithm(key.oid()));
            let alg: JwsAlgorithm = key.alg().parse().unwrap();
            assert_eq!(
                DefaultVerifier.verify(alg, tbs, signature, &akp(key)),
                Ok(())
            );

            // Not over anything else, and not under the key of another parameter set.
            let mut other = tbs.to_vec();
            *other.last_mut().unwrap() ^= 1;
            assert!(
                DefaultVerifier
                    .verify(alg, &other, signature, &akp(key))
                    .is_err()
            );
            for wrong in ML_DSA_KEYS.into_iter().filter(|&wrong| wrong != key) {
                let alg: JwsAlgorithm = wrong.alg().parse().unwrap();
                assert!(
                    DefaultVerifier
                        .verify(alg, tbs, signature, &akp(wrong))
                        .is_err()
                );
            }
        }
    }

    /// The `rfc9881::` testcases of x509-limbo, whose certificates another implementation
    /// signed: the resolver gives the suite's verdict on each, for the suite's reason.
    #[test]
    fn limbo_vectors() {
        for testcase in rfc9881_limbo() {
            let result = testcase.validate();
            assert_eq!(
                result.is_ok(),
                testcase.expects_success(),
                "{}: {result:?}",
                testcase.id
            );
            let alg = match testcase.id.as_str() {
                "rfc9881::ml-dsa-44" => "ML-DSA-44",
                "rfc9881::ml-dsa-65" => "ML-DSA-65",
                "rfc9881::ml-dsa-87" => "ML-DSA-87",
                // "signed with an ML-DSA-44 key that isn't the root's".
                "rfc9881::ml-dsa-44-bad-signature" => {
                    assert_path_error(result, "InvalidSignatureForPublicKey");
                    continue;
                }
                // "ML-DSA subject public keys cannot be used to establish keys or encrypt
                // data" (RFC 9881 §5); both leaves assert `digitalSignature` too.
                "rfc9881::ml-dsa-44-key-encipherment" | "rfc9881::ml-dsa-44-key-agreement" => {
                    assert!(
                        matches!(result, Err(X509Error::KeyUsage)),
                        "{}",
                        testcase.id
                    );
                    continue;
                }
                other => panic!("{other}"),
            };
            // The key of the leaf, of the parameter set its algorithm identifier names.
            let leaf = der(&testcase.peer_certificate);
            let key = serde_json::to_value(result.unwrap()).unwrap();
            assert_eq!(key["kty"], "AKP");
            assert_eq!(key["alg"], alg);
            assert_eq!(
                key["pub"],
                common::encode(bits(elements(subject_and_key(&leaf).1)[1]))
            );
        }
    }

    #[test]
    fn chains_of_ml_dsa_certificates_validate() {
        // Each parameter set certifies a key of its own set.
        for key in ML_DSA_KEYS {
            let root = root(key);
            let leaf = Subject::leaf(key).issued_by(&root);
            assert_eq!(validate(&root.root(), &[leaf]).unwrap(), akp(key));
        }
        // And one of another: ML-DSA-87 certifies ML-DSA-65, which certifies ML-DSA-44.
        let (root, ca) = (root(Key::MlDsa87), intermediate(Key::MlDsa65));
        let leaf = Subject::leaf(Key::MlDsa44).issued_by(&ca);
        let ca_certificate = ca.ca().issued_by(&root);
        let chain = [leaf.clone(), ca_certificate.clone()];
        assert_eq!(validate(&root.root(), &chain).unwrap(), akp(Key::MlDsa44));
        // The intermediate CA is a trust anchor as good as the root.
        assert_eq!(
            validate(&ca_certificate, &chain).unwrap(),
            akp(Key::MlDsa44)
        );
        // Without the intermediate certificate, the leaf has no issuer.
        assert_path_error(validate(&root.root(), &[leaf]), "UnknownIssuer");
    }

    /// A path may mix ML-DSA with the other algorithms, in either direction: a migration to
    /// ML-DSA starts with one certificate of a chain.
    #[test]
    fn chains_mix_ml_dsa_with_other_algorithms() {
        let p256 = Es256Signer::rfc7515_a3().public_jwk();
        let ed25519 = common::Ed25519Signer::rfc8037().public_jwk();
        for key in ML_DSA_KEYS {
            // An ML-DSA leaf under a CA of another algorithm.
            for classic in [Key::P256, Key::Ed25519] {
                let root = root(classic);
                let leaf = Subject::leaf(key).issued_by(&root);
                assert_eq!(validate(&root.root(), &[leaf]).unwrap(), akp(key));
            }
            // A leaf of another algorithm under an ML-DSA CA.
            let root = root(key);
            for (classic, jwk) in [(Key::P256, &p256), (Key::Ed25519, &ed25519)] {
                let leaf = Subject::leaf(classic).issued_by(&root);
                assert_eq!(&validate(&root.root(), &[leaf]).unwrap(), jwk);
            }
        }
        // Three certificates, the ML-DSA one in the middle and at both ends.
        for (root_key, ca_key, leaf_key) in [
            (Key::Ed25519, Key::MlDsa65, Key::P256),
            (Key::MlDsa87, Key::P256, Key::MlDsa44),
            (Key::P256, Key::Ed25519, Key::MlDsa87),
            (Key::MlDsa44, Key::MlDsa65, Key::Ed25519),
        ] {
            let (root, ca) = (root(root_key), intermediate(ca_key));
            let chain = [
                Subject::leaf(leaf_key).issued_by(&ca),
                ca.ca().issued_by(&root),
            ];
            let key = validate(&root.root(), &chain).unwrap();
            let expected = match leaf_key {
                Key::P256 => p256.clone(),
                Key::Ed25519 => ed25519.clone(),
                ml_dsa => akp(ml_dsa),
            };
            assert_eq!(key, expected, "{root_key:?}, {ca_key:?}, {leaf_key:?}");
        }
    }

    /// RFC 9881 §2: "The contents of the parameters component for each algorithm MUST be
    /// absent", for a signature and for a key.
    #[test]
    fn algorithm_identifiers_have_no_parameters() {
        for key in ML_DSA_KEYS {
            let with_null = algorithm_with_null(key.oid());

            // The signature of a certificate, signed over what the certificate says.
            let root = root(key);
            let tbs = Subject::leaf(Key::P256).tbs(&root.name, &with_null);
            let leaf = certificate(&tbs, &with_null, &key.sign(&tbs));
            assert_path_error(
                validate(&root.root(), &[leaf]),
                "UnsupportedSignatureAlgorithmContext",
            );

            // The key of a CA, the anchor here, under which a well-formed leaf is signed.
            let spki = sequence(&[&with_null, elements(&key.spki())[1]]);
            let anchor = root.ca().with_spki(spki.clone()).issued_by(&root);
            let leaf = Subject::leaf(Key::P256).issued_by(&root);
            assert_path_error(
                validate(&anchor, &[leaf]),
                "UnsupportedSignatureAlgorithmForPublicKeyContext",
            );

            // The key of a leaf.
            let classic = super::root(Key::P256);
            let leaf = Subject::leaf(key).with_spki(spki).issued_by(&classic);
            let error = validate(&classic.root(), &[leaf]).unwrap_err();
            assert!(
                matches!(&error, X509Error::InvalidKey(reason) if reason.contains("RFC 9881")),
                "{error}"
            );
        }
    }

    /// RFC 9881 §4: the key is the `pkEncode` of its parameter set, 1312, 1952 or 2592 octets.
    #[test]
    fn ml_dsa_keys_have_the_length_of_their_parameter_set() {
        let classic = root(Key::P256);
        for key in ML_DSA_KEYS {
            let spki = key.spki();
            let public = bits(elements(&spki)[1]);
            let other = ML_DSA_KEYS[usize::from(key == Key::MlDsa44)].spki();
            let longer = [public, &[0]].concat();
            for wrong in [
                &public[..public.len() - 1],
                &longer,
                &[],
                // A key of another parameter set under this one's identifier.
                bits(elements(&other)[1]),
            ] {
                let spki = sequence(&[&algorithm(key.oid()), &bit_string(wrong)]);

                // As the key of a leaf.
                let leaf = Subject::leaf(key)
                    .with_spki(spki.clone())
                    .issued_by(&classic);
                let error = validate(&classic.root(), &[leaf]).unwrap_err();
                assert!(matches!(error, X509Error::InvalidKey(_)), "{error}");

                // As the key of a CA, which then verifies nothing its true key signed.
                let root = root(key);
                let anchor = root.ca().with_spki(spki).issued_by(&root);
                let leaf = Subject::leaf(Key::P256).issued_by(&root);
                assert_path_error(validate(&anchor, &[leaf]), "InvalidSignatureForPublicKey");
            }
        }
    }

    #[test]
    fn ml_dsa_signatures_are_verified() {
        for key in ML_DSA_KEYS {
            let root = root(key);
            let anchor = root.root();
            let algorithm = algorithm(key.oid());
            let subject = Subject::leaf(Key::P256);
            let tbs = subject.tbs(&root.name, &algorithm);
            let signature = key.sign(&tbs);
            let leaf = |tbs: &[u8], signature: &[u8]| vec![certificate(tbs, &algorithm, signature)];
            assert!(validate(&anchor, &leaf(&tbs, &signature)).is_ok());

            // A signature with one bit flipped, at either end, cut short, or absent.
            let (mut first, mut last) = (signature.clone(), signature.clone());
            first[0] ^= 0x80;
            *last.last_mut().unwrap() ^= 0x01;
            for forged in [
                &first[..],
                &last[..],
                &signature[..signature.len() - 1],
                &[],
            ] {
                assert_path_error(
                    validate(&anchor, &leaf(&tbs, forged)),
                    "InvalidSignatureForPublicKey",
                );
            }
            // A signature over another certificate: the same subject with another key.
            let other = Subject::leaf(Key::Ed25519).tbs(&root.name, &algorithm);
            assert_path_error(
                validate(&anchor, &leaf(&other, &signature)),
                "InvalidSignatureForPublicKey",
            );
            // A signature with a context string, which RFC 9881 §3 leaves empty.
            let seed: [u8; 32] = core::array::from_fn(|index| u8::try_from(index).unwrap());
            let with_context = match key {
                Key::MlDsa44 => sign_with_context::<ml_dsa::MlDsa44>(&seed, &tbs),
                Key::MlDsa65 => sign_with_context::<ml_dsa::MlDsa65>(&seed, &tbs),
                _ => sign_with_context::<ml_dsa::MlDsa87>(&seed, &tbs),
            };
            assert_path_error(
                validate(&anchor, &leaf(&tbs, &with_context)),
                "InvalidSignatureForPublicKey",
            );
        }
    }

    /// The signature of a certificate is a BIT STRING of whole octets that holds the
    /// signature of its parameter set and nothing else (RFC 9881 §3: "the resulting signature
    /// value is then ASN.1 encoded as a BIT STRING").
    #[test]
    fn ml_dsa_signatures_are_bit_strings_of_their_length() {
        for key in ML_DSA_KEYS {
            let root = root(key);
            let resolver = X509Resolver::new([root.root()]).unwrap();
            let algorithm = algorithm(key.oid());
            let tbs = Subject::leaf(Key::P256).tbs(&root.name, &algorithm);
            let signature = key.sign(&tbs);
            // A certificate whose `signatureValue` is the element `value`.
            let with = |value: &[u8]| {
                let certificate = sequence(&[&tbs, &algorithm, value]);
                resolver.validate(&[certificate], DEFAULT_TIME)
            };
            assert!(with(&bit_string(&signature)).is_ok());

            // Unused bits in the last octet, or another type than BIT STRING.
            for unused in 1..=7 {
                let value = tlv(0x03, &[&[unused], &signature[..]].concat());
                assert!(with(&value).is_err(), "{key:?}: {unused} unused bits");
            }
            assert!(with(&tlv(0x04, &signature)).is_err(), "{key:?}");

            // The signature with an octet before or after it, twice, of 32 kilobytes, and
            // of its length without being one.
            for forged in [
                [&signature[..], &[0]].concat(),
                [&[0], &signature[..]].concat(),
                [&signature[..], &signature[..]].concat(),
                vec![0; 1 << 15],
                vec![0x00; signature.len()],
                vec![0xff; signature.len()],
            ] {
                assert_path_error(with(&bit_string(&forged)), "InvalidSignatureForPublicKey");
            }
            // A megabyte is more than `rustls-webpki` reads a certificate of.
            assert!(
                matches!(
                    with(&bit_string(&vec![0; 1 << 20])),
                    Err(X509Error::InvalidCertificate { index: 0, .. })
                ),
                "{key:?}"
            );
            // One bit flipped, all along the signature.
            for position in (0..signature.len()).step_by(97) {
                let mut forged = signature.clone();
                forged[position] ^= 0x10;
                assert_path_error(with(&bit_string(&forged)), "InvalidSignatureForPublicKey");
            }
            // The signature of another parameter set over the same certificate.
            for other in ML_DSA_KEYS.into_iter().filter(|&other| other != key) {
                assert_path_error(
                    with(&bit_string(&other.sign(&tbs))),
                    "InvalidSignatureForPublicKey",
                );
            }
        }
    }

    /// RFC 9881 §4: a key is the two elements of a `SubjectPublicKeyInfo`, the identifier
    /// without parameters and the key as a BIT STRING of whole octets, and nothing else, as
    /// the key of a leaf and as the key of a CA.
    #[test]
    fn ml_dsa_keys_are_read_strictly() {
        let classic = root(Key::P256);
        for key in ML_DSA_KEYS {
            let spki = key.spki();
            let public = bits(elements(&spki)[1]);
            let identifier = algorithm(key.oid());
            let parameters = |parameters: &[u8]| sequence(&[&oid(key.oid()), parameters]);
            let longer = [public, &vec![0; 1 << 14][..]].concat();
            let cases: [(&str, Vec<u8>); 10] = [
                (
                    "an empty SEQUENCE as parameters",
                    sequence(&[&parameters(&[0x30, 0x00]), &bit_string(public)]),
                ),
                (
                    "an empty OCTET STRING as parameters",
                    sequence(&[&parameters(&[0x04, 0x00]), &bit_string(public)]),
                ),
                (
                    "the OID again as parameters",
                    sequence(&[&parameters(&oid(key.oid())), &bit_string(public)]),
                ),
                (
                    "unused bits",
                    sequence(&[&identifier, &tlv(0x03, &[&[1], public].concat())]),
                ),
                (
                    "16 kilobytes after the key",
                    sequence(&[&identifier, &bit_string(&longer)]),
                ),
                (
                    "a BIT STRING without content",
                    sequence(&[&identifier, &tlv(0x03, &[])]),
                ),
                (
                    "an element after the key",
                    sequence(&[&identifier, &bit_string(public), &[0x05, 0x00]]),
                ),
                (
                    "the key as an OCTET STRING",
                    sequence(&[&identifier, &tlv(0x04, public)]),
                ),
                (
                    "the key as an OCTET STRING in the BIT STRING",
                    sequence(&[&identifier, &bit_string(&tlv(0x04, public))]),
                ),
                ("no key", sequence(&[&identifier])),
            ];
            for (what, spki) in cases {
                let leaf = Subject::leaf(key)
                    .with_spki(spki.clone())
                    .issued_by(&classic);
                let result = validate(&classic.root(), &[leaf]);
                assert!(result.is_err(), "{key:?} leaf with {what}");

                // A CA with such a key verifies nothing its true key signed, as an anchor
                // or as an intermediate.
                let root = root(key);
                let leaf = Subject::leaf(Key::P256).issued_by(&root);
                let anchor = root.ca().with_spki(spki.clone()).issued_by(&root);
                let result = X509Resolver::new([anchor]).and_then(|resolver| {
                    resolver.validate(std::slice::from_ref(&leaf), DEFAULT_TIME)
                });
                assert!(result.is_err(), "{key:?} anchor with {what}");
                let ca = root.ca().with_spki(spki).issued_by(&classic);
                let result = validate(&classic.root(), &[leaf, ca]);
                assert!(result.is_err(), "{key:?} intermediate with {what}");
            }
        }
    }

    fn sign_with_context<P: ml_dsa::MlDsaParams>(seed: &[u8; 32], message: &[u8]) -> Vec<u8> {
        let key = ml_dsa::SigningKey::<P>::from_seed(seed.into());
        let signature = key.expanded_key().sign_deterministic(message, b"x5c");
        signature.unwrap().encode().to_vec()
    }

    /// A signature algorithm verifies under its own kind of key only: an ML-DSA signature
    /// identifier does not make a signature under an ECDSA key an ML-DSA one, nor the reverse,
    /// and each parameter set is a kind of its own.
    #[test]
    fn a_signature_verifies_under_the_key_of_its_algorithm_only() {
        let subject = Subject::leaf(Key::Ed25519);
        for (anchor_key, named, signer) in [
            // An ML-DSA identifier under a P-256 key, whoever signed.
            (Key::P256, Key::MlDsa44, Key::MlDsa44),
            (Key::P256, Key::MlDsa44, Key::P256),
            (Key::Ed25519, Key::MlDsa65, Key::MlDsa65),
            // An ECDSA or Ed25519 identifier under an ML-DSA key.
            (Key::MlDsa44, Key::P256, Key::P256),
            (Key::MlDsa65, Key::P256, Key::MlDsa65),
            (Key::MlDsa87, Key::Ed25519, Key::Ed25519),
            // One parameter set's identifier under the key of another.
            (Key::MlDsa65, Key::MlDsa44, Key::MlDsa44),
            (Key::MlDsa65, Key::MlDsa44, Key::MlDsa65),
            (Key::MlDsa44, Key::MlDsa87, Key::MlDsa87),
        ] {
            let root = root(anchor_key);
            let algorithm = algorithm(named.oid());
            let tbs = subject.tbs(&root.name, &algorithm);
            let leaf = certificate(&tbs, &algorithm, &signer.sign(&tbs));
            assert_path_error(
                validate(&root.root(), &[leaf]),
                "UnsupportedSignatureAlgorithmForPublicKeyContext",
            );
        }
        // The two places a certificate names its signature algorithm in agree, or it does not
        // read as a certificate.
        let root = root(Key::MlDsa65);
        let tbs = subject.tbs(&root.name, &algorithm(ML_DSA_44));
        let leaf = certificate(&tbs, &algorithm(ML_DSA_65), &Key::MlDsa65.sign(&tbs));
        let error = validate(&root.root(), &[leaf]).unwrap_err();
        assert!(
            matches!(&error, X509Error::InvalidCertificate { index: 0, .. })
                && error.to_string().contains("SignatureAlgorithmMismatch"),
            "{error}"
        );
    }

    /// RFC 9881 §8.3: "The HashML-DSA mode defined in Section 5.4 of [FIPS204] MUST NOT be
    /// used", for a key or for a signature. Its identifiers name nothing here.
    #[test]
    fn hash_ml_dsa_is_refused() {
        let hash_ml_dsa = algorithm(HASH_ML_DSA_44);
        let authority = root(Key::MlDsa44);

        // A leaf whose key is one for HashML-DSA.
        let classic = root(Key::P256);
        let spki = sequence(&[&hash_ml_dsa, elements(&Key::MlDsa44.spki())[1]]);
        let leaf = Subject::leaf(Key::MlDsa44).with_spki(spki.clone());
        let error = validate(&classic.root(), &[leaf.issued_by(&classic)]).unwrap_err();
        assert!(
            matches!(&error, X509Error::UnsupportedKey(reason) if reason.contains(HASH_ML_DSA_44)),
            "{error}"
        );

        // A certificate signed with HashML-DSA, under an ML-DSA key and under a HashML-DSA one.
        let tbs = Subject::leaf(Key::P256).tbs(&authority.name, &hash_ml_dsa);
        let leaf = certificate(&tbs, &hash_ml_dsa, &Key::MlDsa44.sign(&tbs));
        for anchor in [
            authority.root(),
            authority.ca().with_spki(spki).issued_by(&authority),
        ] {
            assert_path_error(
                validate(&anchor, std::slice::from_ref(&leaf)),
                "UnsupportedSignatureAlgorithmContext",
            );
        }

        // A HashML-DSA signature under the identifier of ML-DSA: the certificate says it is
        // signed with pure ML-DSA, and is signed with HashML-DSA with SHA-512 by the same
        // key. The two sign different messages (FIPS 204 §5.4), so one is not the other.
        for key in ML_DSA_KEYS {
            let authority = root(key);
            let pure = algorithm(key.oid());
            let tbs = Subject::leaf(Key::P256).tbs(&authority.name, &pure);
            let seed: [u8; 32] = core::array::from_fn(|index| u8::try_from(index).unwrap());
            let prehashed = match key {
                Key::MlDsa44 => sign_prehashed::<ml_dsa::MlDsa44>(&seed, &tbs),
                Key::MlDsa65 => sign_prehashed::<ml_dsa::MlDsa65>(&seed, &tbs),
                _ => sign_prehashed::<ml_dsa::MlDsa87>(&seed, &tbs),
            };
            assert_eq!(prehashed.len(), key.sign(&tbs).len());
            assert_path_error(
                validate(&authority.root(), &[certificate(&tbs, &pure, &prehashed)]),
                "InvalidSignatureForPublicKey",
            );
        }
    }

    /// HashML-DSA with SHA-512 and the empty context string over `message` (FIPS 204
    /// Algorithm 4): the internal signature over `1 || 0 || OID || SHA-512(message)`, where
    /// pure ML-DSA signs `0 || 0 || message`.
    fn sign_prehashed<P: ml_dsa::MlDsaParams>(seed: &[u8; 32], message: &[u8]) -> Vec<u8> {
        use sha2::Digest as _;

        let key = ml_dsa::SigningKey::<P>::from_seed(seed.into());
        let key = key.expanded_key();
        let (sha512, digest) = (oid("2.16.840.1.101.3.4.2.3"), sha2::Sha512::digest(message));
        let formatted: [&[u8]; 3] = [&[1, 0], &sha512, &digest];
        let randomness = [0; 32];
        let signature = key.sign_internal(&formatted, (&randomness).into());
        // It is the signature of that message, which the key verifies as such.
        assert!(
            key.verifying_key()
                .verify_internal(&formatted.concat(), &signature)
        );
        signature.encode().to_vec()
    }

    /// RFC 9881 §5: with a `keyUsage`, an ML-DSA key has "at least one of" `digitalSignature`,
    /// `nonRepudiation`, `keyCertSign` and `cRLSign`, and none of `keyEncipherment`,
    /// `dataEncipherment`, `keyAgreement`, `encipherOnly` and `decipherOnly`. A token is signed
    /// under the first two; the last five refuse the certificate whatever else it asserts.
    #[test]
    fn key_usage_of_an_ml_dsa_leaf() {
        let classic = root(Key::P256);
        let anchor = classic.root();
        let leaf = |key: Key, usage: Option<&[u8]>| {
            let leaf = Subject::leaf(key).with_key_usage(usage).issued_by(&classic);
            validate(&anchor, &[leaf])
        };
        for key in ML_DSA_KEYS {
            let signing: [Option<&[u8]>; 5] = [
                None,
                Some(&[DIGITAL_SIGNATURE]),
                Some(&[NON_REPUDIATION]),
                Some(&[DIGITAL_SIGNATURE, NON_REPUDIATION]),
                Some(&[DIGITAL_SIGNATURE, CRL_SIGN]),
            ];
            for signs in signing {
                assert_eq!(leaf(key, signs).unwrap(), akp(key), "{signs:?}");
            }
            for refused in [
                // What RFC 9881 §5 forbids.
                &[DIGITAL_SIGNATURE, KEY_ENCIPHERMENT][..],
                &[DIGITAL_SIGNATURE, DATA_ENCIPHERMENT],
                &[DIGITAL_SIGNATURE, KEY_AGREEMENT],
                &[DIGITAL_SIGNATURE, ENCIPHER_ONLY],
                &[DIGITAL_SIGNATURE, DECIPHER_ONLY],
                &[NON_REPUDIATION, KEY_AGREEMENT, ENCIPHER_ONLY],
                &[NON_REPUDIATION, KEY_AGREEMENT, DECIPHER_ONLY],
                &[KEY_ENCIPHERMENT],
                // A key that signs certificates or CRLs, and not tokens.
                &[KEY_CERT_SIGN],
                &[CRL_SIGN],
                &[KEY_CERT_SIGN, CRL_SIGN],
                &[DIGITAL_SIGNATURE, KEY_CERT_SIGN],
                // No bit at all.
                &[],
            ] {
                assert!(
                    matches!(leaf(key, Some(refused)), Err(X509Error::KeyUsage)),
                    "{key:?}: {refused:?}"
                );
            }
        }
        // The rule is one of ML-DSA keys: an elliptic curve key may agree on keys.
        for allowed in [
            &[DIGITAL_SIGNATURE, KEY_AGREEMENT][..],
            &[DIGITAL_SIGNATURE, KEY_ENCIPHERMENT, DATA_ENCIPHERMENT],
            &[DIGITAL_SIGNATURE, KEY_AGREEMENT, DECIPHER_ONLY],
        ] {
            assert!(leaf(Key::P256, Some(allowed)).is_ok(), "{allowed:?}");
        }
    }

    /// RFC 9881 §5 for the certificates that issue others: a CA certificate with an ML-DSA key
    /// and a usage the section forbids issues nothing, as an intermediate or as a trust anchor.
    #[test]
    fn key_usage_of_an_ml_dsa_ca() {
        let forbidden: [&[u8]; 5] = [
            &[KEY_CERT_SIGN, KEY_ENCIPHERMENT],
            &[KEY_CERT_SIGN, DATA_ENCIPHERMENT],
            &[KEY_CERT_SIGN, CRL_SIGN, KEY_AGREEMENT],
            &[DIGITAL_SIGNATURE, KEY_CERT_SIGN, ENCIPHER_ONLY],
            &[KEY_CERT_SIGN, DECIPHER_ONLY],
        ];
        for key in ML_DSA_KEYS {
            let (root, ca) = (root(Key::P256), intermediate(key));
            let leaf = Subject::leaf(Key::Ed25519).issued_by(&ca);
            let chain = |usage: Option<&[u8]>| {
                let ca = ca.ca().with_key_usage(usage).issued_by(&root);
                [leaf.clone(), ca]
            };
            let trusting = |usage: Option<&[u8]>| {
                X509Resolver::new([ca.ca().with_key_usage(usage).issued_by(&ca)])
            };
            let issuing: [Option<&[u8]>; 4] = [
                None,
                Some(&[KEY_CERT_SIGN]),
                Some(&[KEY_CERT_SIGN, CRL_SIGN]),
                // The usage of the RFC's example certificates (Appendix C.3).
                Some(&[DIGITAL_SIGNATURE, KEY_CERT_SIGN, CRL_SIGN]),
            ];
            for issues in issuing {
                assert!(validate(&root.root(), &chain(issues)).is_ok(), "{issues:?}");
                let resolver = trusting(issues).unwrap();
                assert!(
                    resolver
                        .validate(std::slice::from_ref(&leaf), DEFAULT_TIME)
                        .is_ok()
                );
            }
            for usage in forbidden {
                // The leaf is then signed by no CA: `rustls-webpki` reports the path's
                // intermediate as an end-entity certificate.
                assert_path_error(
                    validate(&root.root(), &chain(Some(usage))),
                    "EndEntityUsedAsCa",
                );
                // As a trust anchor it is a CA certificate, refused for its key usage.
                let error = trusting(Some(usage)).unwrap_err();
                assert!(
                    matches!(error, X509Error::TrustAnchorKeyUsage { index: 0 }),
                    "{key:?}: {usage:?}: {error}"
                );
                assert!(error.to_string().contains("RFC 9881"), "{error}");
            }
        }
        // The rule is one of ML-DSA keys.
        let (root, ca) = (root(Key::MlDsa44), intermediate(Key::P256));
        let leaf = Subject::leaf(Key::Ed25519).issued_by(&ca);
        for usage in forbidden {
            let ca = ca.ca().with_key_usage(Some(usage));
            let chain = [leaf.clone(), ca.issued_by(&root)];
            assert!(validate(&root.root(), &chain).is_ok(), "{usage:?}");
            assert!(X509Resolver::new([ca.issued_by(&intermediate(Key::P256))]).is_ok());
        }
    }

    // -----------------------------------------------------------------------------------------
    // A token signed with the ML-DSA key of a certificate
    // -----------------------------------------------------------------------------------------

    /// Signs with the ML-DSA-65 key of a seed, as RFC 9964 §5 has a JWS signed.
    struct MlDsa65Signer {
        seed: [u8; 32],
        public: Vec<u8>,
    }

    #[async_trait::async_trait]
    impl Signer for MlDsa65Signer {
        fn alg(&self) -> JwsAlgorithm {
            JwsAlgorithm::MlDsa65
        }

        fn kid(&self) -> Option<&str> {
            None
        }

        async fn sign(
            &self,
            signing_input: &[u8],
        ) -> Result<Vec<u8>, identity_kit::jose::SignError> {
            Ok(sign_with_seed::<ml_dsa::MlDsa65>(
                &self.seed,
                &self.public,
                signing_input,
            ))
        }
    }

    /// The chain of the x509-limbo testcase `rfc9881::ml-dsa-65`, with the key of its leaf
    /// (`tests/x509-limbo/ml_dsa_signer.json`): `CN=example.com` with the DNS name
    /// `example.com` and an ML-DSA-65 key, under a root with one, valid from 1970 to 2969.
    struct CertifiedMlDsa {
        anchor: Vec<u8>,
        key: Jwk,
        signer: CertifiedSigner<MlDsa65Signer>,
    }

    fn certified_ml_dsa() -> CertifiedMlDsa {
        let fixture: Fixture =
            serde_json::from_str(include_str!("../x509-limbo/ml_dsa_signer.json")).unwrap();
        let chain: Vec<Vec<u8>> = fixture
            .x5c
            .iter()
            .map(|certificate| STANDARD.decode(certificate).unwrap())
            .collect();
        let private: Jwk = serde_json::from_value(fixture.private_jwk.clone()).unwrap();
        let member = |name: &str| common::decode(fixture.private_jwk[name].as_str().unwrap());
        let signer = MlDsa65Signer {
            seed: member("priv").try_into().unwrap(),
            public: member("pub"),
        };
        CertifiedMlDsa {
            anchor: STANDARD.decode(&fixture.trust_anchor).unwrap(),
            key: private.public(),
            signer: CertifiedSigner::new(signer, chain),
        }
    }

    mod jwt {
        use identity_kit::jose::{DefaultVerifier, JwtClaims, encode_compact};
        use identity_kit::resolver::{JwtValidationError, JwtValidationOptions, JwtValidator};

        use super::*;

        async fn token(signer: &dyn Signer, iss: Option<&str>) -> String {
            let mut claims = JwtClaims::new();
            claims.iss = iss.map(str::to_owned);
            claims.exp = Some(DEFAULT_TIME + 600);
            let header = JwsHeader::for_signer(signer).with_typ("JWT");
            let payload = serde_json::to_vec(&claims).unwrap();
            encode_compact(&header, &payload, signer).await.unwrap()
        }

        /// A JWT signed with ML-DSA-65 under an `x5c` chain of ML-DSA certificates: the chain
        /// gives the key, and the key verifies the token.
        #[tokio::test]
        async fn validates_under_a_chain_of_ml_dsa_certificates() {
            let certified = certified_ml_dsa();
            let resolver = X509Resolver::new([certified.anchor.clone()]).unwrap();
            let validator = JwtValidator::new(resolver, DefaultVerifier);
            let options = JwtValidationOptions::new().at(DEFAULT_TIME);

            let anonymous = token(&certified.signer, None).await;
            let validated = validator.validate(&anonymous, &options).await.unwrap();
            assert_eq!(validated.header.alg, JwsAlgorithm::MlDsa65);
            assert_eq!(validated.key, certified.key);
            assert_eq!(
                serde_json::to_value(&validated.key).unwrap()["alg"],
                "ML-DSA-65"
            );
            let KeyReference::X509Chain(chain) = &validated.key_reference else {
                panic!("{:?}", validated.key_reference);
            };
            assert_eq!(
                X509Certificate::from_der(&chain[0]).unwrap().subject(),
                "CN=example.com"
            );

            // An `iss` the certificate names is the issuer's; any other is not.
            let named = token(&certified.signer, Some("https://example.com")).await;
            assert!(validator.validate(&named, &options).await.is_ok());
            let claimed = token(&certified.signer, Some("https://issuer.example")).await;
            assert!(matches!(
                validator.validate(&claimed, &options).await,
                Err(JwtValidationError::KeyNotIssuers { .. })
            ));

            // A token another key signed, under the same chain: the ML-DSA-65 key of RFC 9881.
            let other = MlDsa65Signer {
                seed: core::array::from_fn(|index| u8::try_from(index).unwrap()),
                public: bits(elements(&Key::MlDsa65.spki())[1]).to_vec(),
            };
            let chain = certified.signer.x5c().unwrap().to_vec();
            let forged = token(&CertifiedSigner::new(other, chain), None).await;
            assert!(matches!(
                validator.validate(&forged, &options).await,
                Err(JwtValidationError::Signature(_))
            ));

            // A verifier that does not trust the root resolves no key.
            let untrusting = JwtValidator::new(
                X509Resolver::new([root(Key::MlDsa65).root()]).unwrap(),
                DefaultVerifier,
            );
            assert!(matches!(
                untrusting.validate(&anonymous, &options).await,
                Err(JwtValidationError::KeyResolution { .. })
            ));
        }

        /// The same with an ML-DSA leaf under a P-256 CA and with a P-256 leaf under an
        /// ML-DSA CA: the algorithm of the token is the leaf's, whatever certifies it.
        #[tokio::test]
        async fn validates_under_a_mixed_chain() {
            let options = JwtValidationOptions::new().at(DEFAULT_TIME);

            let classic = root(Key::P256);
            let signer = MlDsa65Signer {
                seed: core::array::from_fn(|index| u8::try_from(index).unwrap()),
                public: bits(elements(&Key::MlDsa65.spki())[1]).to_vec(),
            };
            let chain = vec![Subject::leaf(Key::MlDsa65).issued_by(&classic)];
            let signer = CertifiedSigner::new(signer, chain);
            let validator = JwtValidator::new(
                X509Resolver::new([classic.root()]).unwrap(),
                DefaultVerifier,
            );
            let jwt = token(&signer, Some("https://example.com")).await;
            let validated = validator.validate(&jwt, &options).await.unwrap();
            assert_eq!(validated.header.alg, JwsAlgorithm::MlDsa65);
            assert_eq!(validated.key, akp(Key::MlDsa65));

            let authority = root(Key::MlDsa87);
            let chain = vec![Subject::leaf(Key::P256).issued_by(&authority)];
            let signer = CertifiedSigner::new(Es256Signer::rfc7515_a3(), chain);
            let validator = JwtValidator::new(
                X509Resolver::new([authority.root()]).unwrap(),
                DefaultVerifier,
            );
            let jwt = token(&signer, Some("https://example.com")).await;
            let validated = validator.validate(&jwt, &options).await.unwrap();
            assert_eq!(validated.header.alg, JwsAlgorithm::ES256);
            assert_eq!(validated.key, Es256Signer::rfc7515_a3().public_jwk());
            // The ML-DSA chain does not make another key's signature the leaf's.
            let chain = signer.x5c().unwrap().to_vec();
            let other = CertifiedSigner::new(common::Ed25519Signer::rfc8037(), chain);
            assert!(
                validator
                    .validate(&token(&other, None).await, &options)
                    .await
                    .is_err()
            );
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Without the `ml-dsa` feature
// ---------------------------------------------------------------------------------------------

/// Without the `ml-dsa` feature, a chain with an ML-DSA signature or an ML-DSA leaf key is
/// refused, as an algorithm the resolver does not have.
#[cfg(not(feature = "ml-dsa"))]
#[test]
fn ml_dsa_certificates_are_refused_without_the_feature() {
    // Certificates signed with ML-DSA: every `rfc9881::` testcase, whatever the suite expects.
    for testcase in rfc9881_limbo() {
        assert_path_error(testcase.validate(), "UnsupportedSignatureAlgorithmContext");
    }
    // An ML-DSA key in a leaf another algorithm signed, whatever its key usage: RFC 9881 §5
    // is a rule for keys that are used, which this one is not.
    let classic = root(Key::P256);
    for (key, oid) in [
        (Key::MlDsa44, ML_DSA_44),
        (Key::MlDsa65, ML_DSA_65),
        (Key::MlDsa87, ML_DSA_87),
    ] {
        for usage in [
            &[DIGITAL_SIGNATURE][..],
            &[DIGITAL_SIGNATURE, KEY_ENCIPHERMENT],
        ] {
            let leaf = Subject::leaf(key).with_key_usage(Some(usage));
            let error = validate(&classic.root(), &[leaf.issued_by(&classic)]).unwrap_err();
            assert!(
                matches!(&error, X509Error::UnsupportedKey(reason) if reason.contains(oid)),
                "{error}"
            );
        }
    }
    // The RFC's certificates still read, and are trust anchors nothing validates under.
    for (key, pem) in RFC9881_CERTIFICATES {
        let certificate = X509Certificate::from_der(&der(pem)).unwrap();
        assert!(matches!(
            certificate.public_key(),
            Err(X509Error::UnsupportedKey(_))
        ));
        assert!(X509Resolver::new([der(pem)]).is_ok());
        assert_eq!(subject_and_key(certificate.der()).1, key.spki());
    }
}
