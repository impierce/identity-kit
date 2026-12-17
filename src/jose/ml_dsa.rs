//! ML-DSA (FIPS 204) as RFC 9964 brings it to JOSE: the parameter sets, verification, the
//! external μ of remote signers, the public key of a `SubjectPublicKeyInfo` (RFC 9881) and the
//! signing key of the software key stores. `resolver::x509` verifies the signature of a
//! certificate (RFC 9881 §3) with the same code. The only module that names the `ml-dsa` and
//! `spki` crates.

#[cfg(feature = "ml-dsa")]
use super::VerificationError;
use super::{Jwk, JwkError, JwsAlgorithm};

/// One of the ML-DSA parameter sets of FIPS 204 Table 1, named by its JWS algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ParameterSet {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl ParameterSet {
    /// The parameter set of `alg`; `None` for the algorithms that are not ML-DSA.
    pub(crate) fn of(alg: JwsAlgorithm) -> Option<Self> {
        match alg {
            JwsAlgorithm::MlDsa44 => Some(Self::MlDsa44),
            JwsAlgorithm::MlDsa65 => Some(Self::MlDsa65),
            JwsAlgorithm::MlDsa87 => Some(Self::MlDsa87),
            _ => None,
        }
    }

    pub(crate) fn alg(self) -> JwsAlgorithm {
        match self {
            Self::MlDsa44 => JwsAlgorithm::MlDsa44,
            Self::MlDsa65 => JwsAlgorithm::MlDsa65,
            Self::MlDsa87 => JwsAlgorithm::MlDsa87,
        }
    }

    /// The length of an encoded public key (`pkEncode`, FIPS 204 Table 2).
    pub(crate) fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }

    /// The algorithm identifier of a `SubjectPublicKeyInfo` with a key of this parameter set
    /// (RFC 9881 §2).
    #[cfg(feature = "ml-dsa")]
    fn oid(self) -> spki::ObjectIdentifier {
        // Constants, so a malformed OID fails the build instead of panicking at run time.
        const ML_DSA_44: spki::ObjectIdentifier =
            spki::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.17");
        const ML_DSA_65: spki::ObjectIdentifier =
            spki::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");
        const ML_DSA_87: spki::ObjectIdentifier =
            spki::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19");
        match self {
            Self::MlDsa44 => ML_DSA_44,
            Self::MlDsa65 => ML_DSA_65,
            Self::MlDsa87 => ML_DSA_87,
        }
    }

    /// The length of an encoded signature (`sigEncode`, FIPS 204 Table 2).
    #[cfg(feature = "ml-dsa")]
    fn signature_len(self) -> usize {
        match self {
            Self::MlDsa44 => 2420,
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
        }
    }
}

/// The parameter set and the encoded public key of a DER `SubjectPublicKeyInfo` (RFC 9881 §4).
/// The parameter set is the one the algorithm OID names (RFC 9881 §2), whose parameters must be
/// absent; the length of the public key is left to the caller.
#[cfg(feature = "ml-dsa")]
pub(crate) fn spki_public_key(der: &[u8]) -> Result<(ParameterSet, &[u8]), JwkError> {
    use spki::der::Decode as _;
    let invalid = |reason: String| JwkError::InvalidKey { key: "AKP", reason };
    let key_info =
        spki::SubjectPublicKeyInfoRef::from_der(der).map_err(|error| invalid(error.to_string()))?;
    let algorithm = key_info.algorithm;
    let Some(set) = [
        ParameterSet::MlDsa44,
        ParameterSet::MlDsa65,
        ParameterSet::MlDsa87,
    ]
    .into_iter()
    .find(|set| set.oid() == algorithm.oid) else {
        return Err(invalid(format!(
            "algorithm {} is not ML-DSA-44, ML-DSA-65 or ML-DSA-87",
            algorithm.oid
        )));
    };
    if algorithm.parameters.is_some() {
        return Err(invalid(format!(
            "the {} algorithm identifier has parameters; RFC 9881 §2 requires them absent",
            set.alg()
        )));
    }
    let public = key_info
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| invalid("the public key is not a whole number of octets".to_owned()))?;
    Ok((set, public))
}

/// The external μ of `message` for the ML-DSA public key `key`: the 64-byte digest that FIPS 204
/// signs in place of the message, μ = SHAKE256(tr ‖ 0x00 ‖ 0x00 ‖ message, 64) with
/// tr = SHAKE256(`pub`, 64).
///
/// The two zero octets are pure ML-DSA's domain separator and the length of the empty context
/// string, which RFC 9964 §5 requires. A remote signer that caps the message size signs μ instead
/// (AWS KMS with `MessageType: EXTERNAL_MU`, an HSM): a key store passes it the μ of the JWS
/// signing input, and the signature it returns verifies as an ordinary ML-DSA JWS of that signing
/// input, with [`DefaultVerifier`](super::DefaultVerifier) or any other verifier.
///
/// # Errors
///
/// - [`JwkError::UnexpectedKeyType`] when `key` is not an `AKP` key;
/// - [`JwkError::MissingMember`] when `alg` or `pub` is missing;
/// - [`JwkError::InvalidKey`] when its `alg` is not ML-DSA-44, ML-DSA-65 or ML-DSA-87;
/// - [`JwkError::InvalidBase64Url`] when `pub` is not base64url;
/// - [`JwkError::InvalidKeyLength`] when `pub` is not the length of the parameter set;
/// - [`JwkError::FeatureDisabled`] when the `ml-dsa` feature is off.
pub fn ml_dsa_external_mu(key: &Jwk, message: &[u8]) -> Result<[u8; 64], JwkError> {
    let (_, public) = key.ml_dsa_public_key()?;
    #[cfg(feature = "ml-dsa")]
    {
        Ok(external_mu(&public, message))
    }
    #[cfg(not(feature = "ml-dsa"))]
    {
        let _ = (public, message);
        Err(JwkError::FeatureDisabled {
            key: "ML-DSA",
            feature: "ml-dsa",
        })
    }
}

#[cfg(feature = "ml-dsa")]
fn external_mu(public: &[u8], message: &[u8]) -> [u8; 64] {
    use shake::{ExtendableOutput as _, Shake256, Update as _, XofReader as _};
    let mut tr = [0u8; 64];
    let mut hasher = Shake256::default();
    hasher.update(public);
    hasher.finalize_xof().read(&mut tr);

    let mut mu = [0u8; 64];
    let mut hasher = Shake256::default();
    hasher.update(&tr);
    hasher.update(&[0x00, 0x00]);
    hasher.update(message);
    hasher.finalize_xof().read(&mut mu);
    mu
}

/// Verifies `signature` over `message` with the ML-DSA key `key`, pure ML-DSA with the empty
/// context string (FIPS 204 Algorithm 3, RFC 9964 §5). The parameter set is the key's `alg`,
/// which the caller has checked against the JWS `alg`.
#[cfg(feature = "ml-dsa")]
pub(crate) fn verify(message: &[u8], signature: &[u8], key: &Jwk) -> Result<(), VerificationError> {
    let (set, public) = key.ml_dsa_public_key()?;
    if signature.len() != set.signature_len() {
        return Err(VerificationError::InvalidSignatureLength {
            expected: set.signature_len(),
            actual: signature.len(),
        });
    }
    if verify_encoded(set, &public, message, signature) {
        Ok(())
    } else {
        Err(VerificationError::InvalidSignature)
    }
}

/// Whether `signature` over `message` verifies with `public`, an encoded public key of `set`
/// (`pkEncode`): pure ML-DSA with the empty context string, which is also how RFC 9881 §3 signs a
/// certificate. `false` too for a key or a signature that is not of the parameter set's length.
#[cfg(feature = "ml-dsa")]
pub(crate) fn verify_encoded(
    set: ParameterSet,
    public: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    match set {
        ParameterSet::MlDsa44 => verify_as::<ml_dsa::MlDsa44>(public, message, signature),
        ParameterSet::MlDsa65 => verify_as::<ml_dsa::MlDsa65>(public, message, signature),
        ParameterSet::MlDsa87 => verify_as::<ml_dsa::MlDsa87>(public, message, signature),
    }
}

/// Whether `signature` verifies; `false` too for a key or a signature of another length than the
/// parameter set's, and for a signature that does not decode (`sigDecode`).
#[cfg(feature = "ml-dsa")]
fn verify_as<P: ml_dsa::MlDsaParams>(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let (Ok(public), Ok(signature)) = (
        ml_dsa::EncodedVerifyingKey::<P>::try_from(public),
        ml_dsa::Signature::<P>::try_from(signature),
    ) else {
        return false;
    };
    ml_dsa::VerifyingKey::<P>::decode(&public).verify_with_context(message, &[], &signature)
}

/// An ML-DSA private key of the software key stores: the 32-byte seed RFC 9964 §4 stores in
/// `priv`, the public key it derives and the expanded key that signs. Zeroized on drop.
#[cfg(all(feature = "ml-dsa", any(feature = "in-memory", feature = "software")))]
pub(crate) struct SigningKey {
    public: Vec<u8>,
    key: Key,
}

/// The key of one parameter set. `ml_dsa::SigningKey` keeps its seed and expanded key on the
/// heap and zeroizes both on drop; boxed, since its public part is tens of kilobytes too.
#[cfg(all(feature = "ml-dsa", any(feature = "in-memory", feature = "software")))]
enum Key {
    MlDsa44(Box<ml_dsa::SigningKey<ml_dsa::MlDsa44>>),
    MlDsa65(Box<ml_dsa::SigningKey<ml_dsa::MlDsa65>>),
    MlDsa87(Box<ml_dsa::SigningKey<ml_dsa::MlDsa87>>),
}

#[cfg(all(feature = "ml-dsa", any(feature = "in-memory", feature = "software")))]
impl SigningKey {
    /// The key of `set` that `seed` derives (`ML-DSA.KeyGen_internal`, FIPS 204 Algorithm 6).
    pub(crate) fn from_seed(set: ParameterSet, seed: &[u8; 32]) -> Self {
        let (key, public) = match set {
            ParameterSet::MlDsa44 => {
                let (key, public) = derive::<ml_dsa::MlDsa44>(seed);
                (Key::MlDsa44(key), public)
            }
            ParameterSet::MlDsa65 => {
                let (key, public) = derive::<ml_dsa::MlDsa65>(seed);
                (Key::MlDsa65(key), public)
            }
            ParameterSet::MlDsa87 => {
                let (key, public) = derive::<ml_dsa::MlDsa87>(seed);
                (Key::MlDsa87(key), public)
            }
        };
        Self { public, key }
    }

    pub(crate) fn parameter_set(&self) -> ParameterSet {
        match self.key {
            Key::MlDsa44(_) => ParameterSet::MlDsa44,
            Key::MlDsa65(_) => ParameterSet::MlDsa65,
            Key::MlDsa87(_) => ParameterSet::MlDsa87,
        }
    }

    pub(crate) fn seed(&self) -> &[u8; 32] {
        match &self.key {
            Key::MlDsa44(key) => key.as_seed().as_ref(),
            Key::MlDsa65(key) => key.as_seed().as_ref(),
            Key::MlDsa87(key) => key.as_seed().as_ref(),
        }
    }

    /// The encoded public key (`pkEncode`).
    pub(crate) fn public_key(&self) -> &[u8] {
        &self.public
    }

    /// Signs `message` with hedged (randomized) ML-DSA and the empty context string (FIPS 204
    /// Algorithm 2, RFC 9964 §5), with fresh randomness from the operating system.
    ///
    /// # Errors
    ///
    /// When the operating system's random number generator fails.
    pub(crate) fn sign(&self, message: &[u8]) -> Result<Vec<u8>, ml_dsa::Error> {
        let mut random = getrandom::SysRng;
        // `ml_dsa::SigningKey` itself signs deterministically only; hedged signing is its
        // expanded key's.
        Ok(match &self.key {
            Key::MlDsa44(key) => key
                .expanded_key()
                .sign_randomized(message, &[], &mut random)?
                .encode()
                .to_vec(),
            Key::MlDsa65(key) => key
                .expanded_key()
                .sign_randomized(message, &[], &mut random)?
                .encode()
                .to_vec(),
            Key::MlDsa87(key) => key
                .expanded_key()
                .sign_randomized(message, &[], &mut random)?
                .encode()
                .to_vec(),
        })
    }
}

/// The key `seed` derives and its encoded public key. The seed is borrowed as ml-dsa's `Seed`,
/// so this crate makes no copy of it or of the expanded key; ml-dsa 0.1's key generation still
/// leaves its own intermediates on the stack.
#[cfg(all(feature = "ml-dsa", any(feature = "in-memory", feature = "software")))]
fn derive<P: ml_dsa::MlDsaParams>(seed: &[u8; 32]) -> (Box<ml_dsa::SigningKey<P>>, Vec<u8>) {
    let key = Box::new(ml_dsa::SigningKey::<P>::from_seed(seed.into()));
    let public = key.expanded_key().verifying_key().encode().to_vec();
    (key, public)
}
