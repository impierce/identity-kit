//! The JWS JSON Serialization of an SD-JWT (RFC 9901 §8).

use core::fmt;
use core::str::FromStr;

use serde::{Serialize, Serializer};
use serde_json::{Map, Value};

use super::sd_jwt::{
    check_distinct, hash_algorithm, kept_at, parse_disclosures, process, selected,
};
use super::{
    ClaimPath, Disclosure, HashAlgorithm, KB_JWT_TYP, KeyBinding, Processed, SdJwt, SdJwtError,
};
use crate::cause::quoted;
use crate::jose::{JsonJws, JsonSignature, JwsHeader, Signer};
use crate::vc::Jwt;

/// An SD-JWT in the JWS JSON Serialization (RFC 9901 §8): the issuer-signed payload under one
/// signature or several, its [`Disclosure`]s and an optional key binding JWT.
///
/// Where the compact form has one signature, this one has up to
/// [`JsonJws::MAX_SIGNATURES`], each with its own protected header and so its own `alg` and
/// `kid`: an issuer signs one credential in a classic and a post-quantum algorithm, and a
/// verifier validates the signatures in the algorithms it accepts
/// ([`SdJwtCredentialValidator::validate_json`](super::SdJwtCredentialValidator::validate_json)).
/// The disclosures and the key binding JWT are not repeated per signature: they are the
/// `disclosures` and `kb_jwt` parameters of the first unprotected header (§8.1, §8.3).
///
/// The payload, the disclosures and what they disclose are those of an [`SdJwt`]:
/// [`process`](Self::process), [`select`](Self::select), [`disclose`](Self::disclose) and
/// [`sign_key_binding`](Self::sign_key_binding) work as there.
/// [`to_compact`](Self::to_compact) is the compact SD-JWT of one signature, and
/// [`from_compact`](Self::from_compact) the flattened form of a compact SD-JWT.
///
/// # The key binding JWT covers the first signature
///
/// The `sd_hash` of the key binding JWT is taken over the compact SD-JWT of the *first*
/// signature: its protected header, the payload, its signature, and the disclosures (§8.1).
/// The other signatures, and every unprotected header parameter but `disclosures`, are not
/// covered. So a holder's key binding JWT stays valid when signatures after the first are
/// removed, added or exchanged with one another, and not when the first signature is replaced,
/// removed or moved from the first place: of the order of the signatures, it binds the first
/// position and nothing else.
///
/// # What `parse` refuses
///
/// What [`JsonJws::parse`] refuses, and:
///
/// - `disclosures` or `kb_jwt` anywhere but in the first unprotected header (§8.3): in a
///   later unprotected header, in a protected header, or as a member of the JWS or of a
///   signature next to `header`. Earlier drafts of the specification had the two as members
///   of the JWS; read leniently, such an SD-JWT would be one that discloses nothing.
/// - A `disclosures` that is not an array of disclosures, each given once; a `kb_jwt` that is
///   not a compact JWS this crate can decode, one signed in an algorithm it does not know
///   included.
///
/// An SD-JWT without `disclosures` is one with none. This type always writes the parameter,
/// as an empty array when there is nothing to disclose (§8.1 has it in every SD-JWT).
///
/// Other unprotected header parameters are kept and not interpreted here. The RFC's own
/// example names the key of each signature in an unprotected `kid`; the validator accepts
/// that one and no other.
///
/// # Examples
///
/// An issuer signs one credential with two keys, and a verifier for which both signatures
/// must be there validates it:
///
/// ```
/// # #[cfg(feature = "in-memory")]
/// # tokio::runtime::Builder::new_current_thread().build()?.block_on(async {
/// use identity_kit::did::DidDocument;
/// use identity_kit::jose::{DefaultVerifier, JwsAlgorithm, KeyType};
/// use identity_kit::keys::{InMemoryKeyStore, KeySigner, KeySpec, KeyStore};
/// use identity_kit::resolver::DocumentKeyResolver;
/// use identity_kit::sd_jwt_vc::validation::SdJwtValidationOptions;
/// use identity_kit::sd_jwt_vc::{SdJwtCredentialValidator, SdJwtJson, SdJwtVcBuilder};
///
/// // The issuer's keys, each a verification method of its DID document.
/// let store = InMemoryKeyStore::new();
/// let key = store.generate(KeySpec::new(KeyType::P256, JwsAlgorithm::ES256)).await?;
/// let es256 = KeySigner::new(&store, key, JwsAlgorithm::ES256)
///     .await?
///     .with_kid("did:web:issuer.example#es256");
/// let key = store.generate(KeySpec::new(KeyType::Ed25519, JwsAlgorithm::EdDSA)).await?;
/// let eddsa = KeySigner::new(&store, key, JwsAlgorithm::EdDSA)
///     .await?
///     .with_kid("did:web:issuer.example#eddsa");
/// let document: DidDocument = serde_json::from_value(serde_json::json!({
///     "id": "did:web:issuer.example",
///     "verificationMethod": [{
///         "id": "did:web:issuer.example#es256",
///         "type": "JsonWebKey",
///         "controller": "did:web:issuer.example",
///         "publicKeyJwk": es256.public_jwk()
///     }, {
///         "id": "did:web:issuer.example#eddsa",
///         "type": "JsonWebKey",
///         "controller": "did:web:issuer.example",
///         "publicKeyJwk": eddsa.public_jwk()
///     }],
///     "assertionMethod": ["did:web:issuer.example#es256", "did:web:issuer.example#eddsa"]
/// }))?;
///
/// // One credential, signed once with each key.
/// let issued = SdJwtVcBuilder::new("https://credentials.example.com/identity_credential")
///     .with_issuer("did:web:issuer.example")
///     .with_claim("given_name", "Erika")
///     .conceal(["given_name"])
///     .sign_json(&[&es256, &eddsa])
///     .await?;
/// assert_eq!(issued.signatures().len(), 2);
///
/// // The text that travels, read again.
/// let received = SdJwtJson::parse(&issued.to_string())?;
///
/// // Both signatures must be there, and both must hold.
/// let validator =
///     SdJwtCredentialValidator::new(DocumentKeyResolver::new(document), DefaultVerifier);
/// let options = SdJwtValidationOptions::new()
///     .with_required_algorithms([JwsAlgorithm::ES256, JwsAlgorithm::EdDSA]);
/// let validated = validator.validate_json(&received, &options).await?;
/// assert_eq!(validated.signatures.len(), 2);
/// assert_eq!(validated.credential.payload()["given_name"], "Erika");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// # })?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct SdJwtJson {
    // The first unprotected header of `jws` always carries `disclosures` and `kb_jwt` as the
    // fields below have them (`sync`).
    jws: JsonJws,
    disclosures: Vec<Disclosure>,
    key_binding: Option<Jwt>,
}

impl SdJwtJson {
    /// The unprotected header parameter that holds the disclosures (RFC 9901 §8.1).
    pub const DISCLOSURES: &'static str = "disclosures";

    /// The unprotected header parameter that holds the key binding JWT (RFC 9901 §8.1).
    pub const KB_JWT: &'static str = "kb_jwt";

    /// Parses a JWS JSON serialized SD-JWT, general or flattened, without verifying anything.
    ///
    /// The key binding JWT is decoded here, as [`Jwt::new`] decodes any compact JWS, while a
    /// signature over the payload is decoded only when it is validated. So an SD-JWT whose
    /// `kb_jwt` is signed in an algorithm this crate does not know does not parse, and one
    /// with a signature in such an algorithm does.
    ///
    /// # Errors
    ///
    /// [`SdJwtError::Jws`] for what [`JsonJws::parse`] refuses and for a `kb_jwt` that is not a
    /// compact JWS this crate can decode, [`SdJwtError::Format`] for a misplaced or malformed
    /// `disclosures` or `kb_jwt`, and [`SdJwtError::InvalidDisclosure`] or
    /// [`SdJwtError::DuplicateDisclosure`] for the disclosures.
    pub fn parse(json: &str) -> Result<Self, SdJwtError> {
        let (jws, misplaced) = JsonJws::parse_noting(json, &[Self::DISCLOSURES, Self::KB_JWT])?;
        if let Some(name) = misplaced {
            return Err(SdJwtError::Format(format!(
                "`{name}` is a member of the JWS or of a signature; it is a parameter of the \
                 first unprotected header (`header`)"
            )));
        }
        Self::from_jws(jws)
    }

    /// The SD-JWT `jws` is, its disclosures and key binding JWT read from the first unprotected
    /// header.
    ///
    /// A [`JsonJws`] does not keep the members it does not know, so this function cannot see
    /// a `disclosures` or `kb_jwt` that stood outside the unprotected header in the text
    /// `jws` was parsed from; [`parse`](Self::parse) refuses that text.
    ///
    /// # Errors
    ///
    /// As [`parse`](Self::parse), without the errors of [`JsonJws::parse`].
    pub fn from_jws(jws: JsonJws) -> Result<Self, SdJwtError> {
        let first = jws.first_signature().unprotected_header();
        let disclosures = match first.get(Self::DISCLOSURES) {
            None => Vec::new(),
            Some(Value::Array(disclosures)) => {
                let disclosures = disclosures
                    .iter()
                    .map(|disclosure| {
                        disclosure.as_str().ok_or_else(|| {
                            SdJwtError::Format("a member of `disclosures` is not a string".into())
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                parse_disclosures(disclosures)?
            }
            Some(_) => return Err(SdJwtError::Format("`disclosures` is not an array".into())),
        };
        let key_binding = match first.get(Self::KB_JWT) {
            None => None,
            Some(Value::String(kb_jwt)) => Some(Jwt::new(kb_jwt.as_str())?),
            Some(_) => return Err(SdJwtError::Format("`kb_jwt` is not a string".into())),
        };
        Self::assemble(jws, disclosures, key_binding)
    }

    /// `jws` with `disclosures` and `key_binding`, which replace what its first unprotected
    /// header carries; none of the disclosures given twice, as [`parse`](Self::parse) has
    /// them.
    pub(super) fn assemble(
        jws: JsonJws,
        disclosures: Vec<Disclosure>,
        key_binding: Option<Jwt>,
    ) -> Result<Self, SdJwtError> {
        for (index, signature) in jws.signatures().iter().enumerate() {
            for name in [Self::DISCLOSURES, Self::KB_JWT] {
                if signature.protected_header().contains_key(name) {
                    return Err(SdJwtError::Format(format!(
                        "`{name}` in the protected header of signature {index}; it is an \
                         unprotected header parameter"
                    )));
                }
                if index > 0 && signature.unprotected_header().contains_key(name) {
                    return Err(SdJwtError::Format(format!(
                        "`{name}` in the unprotected header of signature {index}; it belongs \
                         in the first"
                    )));
                }
            }
        }
        check_distinct(&disclosures)?;
        let mut sd_jwt = Self {
            jws,
            disclosures,
            key_binding,
        };
        sd_jwt.sync();
        Ok(sd_jwt)
    }

    /// Writes the disclosures and the key binding JWT into the first unprotected header:
    /// `disclosures` always, as an empty array when there are none.
    fn sync(&mut self) {
        let disclosures = Some(Value::Array(
            self.disclosures
                .iter()
                .map(|disclosure| Value::String(disclosure.as_str().to_owned()))
                .collect(),
        ));
        let key_binding = self
            .key_binding
            .as_ref()
            .map(|kb_jwt| Value::String(kb_jwt.as_str().to_owned()));
        for (name, value) in [
            (Self::DISCLOSURES, disclosures),
            (Self::KB_JWT, key_binding),
        ] {
            match value {
                Some(value) => {
                    self.jws
                        .set_unprotected(0, name, value)
                        .expect("neither parameter is in a protected header");
                }
                None => {
                    self.jws.remove_unprotected(0, name);
                }
            }
        }
    }

    /// `sd_jwt` in the flattened JWS JSON Serialization (RFC 9901 §8.2), its key binding JWT
    /// included: the `sd_hash` of one is the same in both serializations.
    ///
    /// # Errors
    ///
    /// [`SdJwtError::Jws`] when the protected header names a parameter twice
    /// ([`JsonJws::from_compact`]), [`SdJwtError::Format`] when it carries `disclosures` or
    /// `kb_jwt`, and [`SdJwtError::DuplicateDisclosure`] when `sd_jwt` holds a disclosure
    /// twice, which [`parse`](Self::parse) would refuse.
    pub fn from_compact(sd_jwt: &SdJwt) -> Result<Self, SdJwtError> {
        let jws = JsonJws::from_compact(&sd_jwt.jwt().decode()?)?;
        Self::assemble(
            jws,
            sd_jwt.disclosures().to_vec(),
            sd_jwt.key_binding_jwt().cloned(),
        )
    }

    /// The compact SD-JWT of the signature at `index`: its protected header, the payload and
    /// its signature as the issuer-signed JWT, with the disclosures.
    ///
    /// The key binding JWT is carried over for the first signature only, whose compact form
    /// its `sd_hash` covers (RFC 9901 §8.1); the compact SD-JWT of another signature has
    /// none.
    ///
    /// An unprotected header parameter besides `disclosures` and `kb_jwt` is refused, as
    /// [`JsonSignature::to_compact`] refuses any: the compact serialization has no place for
    /// one, and an SD-JWT that names its key in an unprotected `kid` would come out naming
    /// none.
    ///
    /// # Errors
    ///
    /// [`SdJwtError::Format`] when there is no signature at `index`, or when its unprotected
    /// header has a parameter besides `disclosures` and `kb_jwt`. [`SdJwtError::Jws`] when the
    /// signature is in an algorithm this crate does not know, or its header has `crit`.
    pub fn to_compact(&self, index: usize) -> Result<SdJwt, SdJwtError> {
        let signature = self
            .jws
            .signatures()
            .get(index)
            .ok_or_else(|| SdJwtError::Format(format!("no signature at index {index}")))?;
        if let Some(name) = signature
            .unprotected_header()
            .keys()
            .find(|name| *name != Self::DISCLOSURES && *name != Self::KB_JWT)
        {
            return Err(SdJwtError::Format(format!(
                "signature {index} has {} in its unprotected header, which the compact \
                 serialization cannot carry",
                quoted(name)
            )));
        }
        let sd_jwt = self.member(signature)?;
        Ok(match &self.key_binding {
            Some(key_binding) if index == 0 => sd_jwt.with_key_binding(key_binding.clone()),
            _ => sd_jwt,
        })
    }

    /// The compact SD-JWT of `signature`, one of this SD-JWT's, without what its unprotected
    /// header carries and without key binding JWT.
    pub(super) fn member(&self, signature: &JsonSignature) -> Result<SdJwt, SdJwtError> {
        let jwt = Jwt::new(signature.signed_compact())?;
        Ok(SdJwt::new(jwt, self.disclosures.clone()))
    }

    /// The JWS: the payload and the signatures, with `disclosures` and `kb_jwt` in the first
    /// unprotected header.
    pub fn jws(&self) -> &JsonJws {
        &self.jws
    }

    /// The signatures over the payload, in the order of the serialization; never empty.
    pub fn signatures(&self) -> &[JsonSignature] {
        self.jws.signatures()
    }

    /// The disclosures, in the order of the serialization.
    pub fn disclosures(&self) -> &[Disclosure] {
        &self.disclosures
    }

    /// The key binding JWT, when this is an SD-JWT+KB.
    pub fn key_binding_jwt(&self) -> Option<&Jwt> {
        self.key_binding.as_ref()
    }

    /// This SD-JWT with `key_binding` as its key binding JWT.
    #[must_use]
    pub fn with_key_binding(mut self, key_binding: Jwt) -> Self {
        self.key_binding = Some(key_binding);
        self.sync();
        self
    }

    /// This SD-JWT without its key binding JWT.
    #[must_use]
    pub fn without_key_binding(mut self) -> Self {
        self.key_binding = None;
        self.sync();
        self
    }

    /// Removes the signature at `index`; the others keep their order, and the disclosures and
    /// the key binding JWT stay in the first unprotected header.
    ///
    /// A holder does this to hand a verifier only the signatures it validates, and an
    /// intermediary can do it to any SD-JWT: see
    /// [`SdJwtValidationOptions::required_algorithms`](super::validation::SdJwtValidationOptions::required_algorithms)
    /// for a verifier that needs a signature to be there. There is no way to add a signature
    /// or to reorder the signatures: only the issuer signs, every signature at once
    /// ([`SdJwtBuilder::sign_json`](super::SdJwtBuilder::sign_json)).
    ///
    /// # Errors
    ///
    /// [`SdJwtError::Format`] when there is no signature at `index`, when it is the only one,
    /// or when it is the first and there is a key binding JWT, whose `sd_hash` covers the
    /// first signature: remove the key binding JWT first
    /// ([`without_key_binding`](Self::without_key_binding)), and sign a new one after.
    pub fn remove_signature(&mut self, index: usize) -> Result<(), SdJwtError> {
        if index == 0 && self.key_binding.is_some() {
            return Err(SdJwtError::Format(
                "the key binding JWT covers the first signature, which cannot be removed \
                 from under it"
                    .to_owned(),
            ));
        }
        let mut jws = self.jws.clone();
        jws.remove_signature(index).map_err(|error| match error {
            crate::jose::JwsError::InvalidJsonSerialization { reason, .. } => {
                SdJwtError::Format(reason)
            }
            error => SdJwtError::Jws(error),
        })?;
        self.jws = jws;
        // With the first signature went the first unprotected header.
        self.sync();
        Ok(())
    }

    /// This SD-JWT in the general syntax (RFC 9901 §8.3).
    #[must_use]
    pub fn into_general(self) -> Self {
        Self {
            jws: self.jws.into_general(),
            ..self
        }
    }

    /// This SD-JWT in the flattened syntax (RFC 9901 §8.2).
    ///
    /// # Errors
    ///
    /// [`SdJwtError::Jws`] when it has more than one signature.
    pub fn into_flattened(self) -> Result<Self, SdJwtError> {
        Ok(Self {
            jws: self.jws.into_flattened()?,
            ..self
        })
    }

    /// The payload as issued: digests in place, nothing disclosed, nothing verified.
    ///
    /// # Errors
    ///
    /// [`SdJwtError::Payload`] when the payload is not a JSON object.
    pub fn payload(&self) -> Result<Map<String, Value>, SdJwtError> {
        serde_json::from_slice(self.jws.payload()).map_err(|e| SdJwtError::Payload {
            reason: "not a JSON object".to_owned(),
            source: Some(e),
        })
    }

    /// The hash algorithm, from `_sd_alg`; SHA-256 when absent.
    ///
    /// # Errors
    ///
    /// As [`SdJwt::hash_algorithm`].
    pub fn hash_algorithm(&self) -> Result<HashAlgorithm, SdJwtError> {
        hash_algorithm(&self.payload()?)
    }

    /// What the `sd_hash` of a key binding JWT is taken over (RFC 9901 §8.1), which is text in
    /// the compact serialization and not in this one: the compact JWS of the first signature
    /// with the payload, and the disclosures, each followed by `~`. An unprotected header
    /// parameter besides `disclosures` has no place in it.
    pub fn to_compact_string_without_key_binding(&self) -> String {
        let mut s = self.jws.first_signature().signed_compact();
        s.push('~');
        for disclosure in &self.disclosures {
            s.push_str(disclosure.as_str());
            s.push('~');
        }
        s
    }

    /// The `sd_hash` of a key binding JWT over this SD-JWT with `alg` (RFC 9901 §8.1); see
    /// [the type documentation](Self#the-key-binding-jwt-covers-the-first-signature) for what
    /// it covers.
    pub fn sd_hash(&self, alg: HashAlgorithm) -> String {
        alg.digest(self.to_compact_string_without_key_binding().as_bytes())
    }

    /// The payload with the disclosures matched to its digests (RFC 9901 §7.1), as
    /// [`SdJwt::process`]. Nothing is verified.
    ///
    /// # Errors
    ///
    /// As [`SdJwt::process`].
    pub fn process(&self) -> Result<Processed, SdJwtError> {
        process(self.payload()?, &self.disclosures)
    }

    /// This SD-JWT with only the disclosures `keep` selects and no key binding JWT, as
    /// [`SdJwt::select`]. Every signature is kept.
    ///
    /// # Errors
    ///
    /// As [`SdJwt::select`].
    pub fn select(&self, mut keep: impl FnMut(&Disclosure) -> bool) -> Result<Self, SdJwtError> {
        let processed = self.process()?;
        let kept: Vec<bool> = self.disclosures.iter().map(&mut keep).collect();
        self.with_disclosures(selected(&self.disclosures, &processed, &kept)?)
    }

    /// This SD-JWT with only the disclosures at `paths` and beneath them, plus the disclosures
    /// they are nested in, and no key binding JWT, as [`SdJwt::disclose`]. Every signature is
    /// kept.
    ///
    /// # Errors
    ///
    /// As [`SdJwt::disclose`].
    pub fn disclose<'a>(
        &self,
        paths: impl IntoIterator<Item = &'a ClaimPath>,
    ) -> Result<Self, SdJwtError> {
        let processed = self.process()?;
        let kept = kept_at(&processed, self.disclosures.len(), paths)?;
        self.with_disclosures(selected(&self.disclosures, &processed, &kept)?)
    }

    /// This SD-JWT with `disclosures` and no key binding JWT.
    fn with_disclosures(&self, disclosures: Vec<Disclosure>) -> Result<Self, SdJwtError> {
        Self::assemble(self.jws.clone(), disclosures, None)
    }

    /// This SD-JWT as an SD-JWT+KB: `binding` signed by the holder with `signer` over the
    /// [`sd_hash`](Self::sd_hash) of this SD-JWT, replacing any key binding JWT present.
    ///
    /// # Errors
    ///
    /// As [`hash_algorithm`](Self::hash_algorithm), or [`SdJwtError::Jws`] when signing
    /// fails.
    pub async fn sign_key_binding(
        self,
        binding: &KeyBinding,
        signer: &dyn Signer,
    ) -> Result<Self, SdJwtError> {
        let alg = self.hash_algorithm()?;
        let claims = binding.claims(self.sd_hash(alg));
        let header = JwsHeader::new(signer.alg()).with_typ(KB_JWT_TYP);
        let key_binding = Jwt::sign(&header, &claims, signer).await?;
        Ok(self.with_key_binding(key_binding))
    }
}

impl fmt::Debug for SdJwtJson {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SdJwtJson")
            .field("jws", &self.jws)
            .field("disclosures", &self.disclosures)
            .field("key_binding", &self.key_binding)
            .finish()
    }
}

impl fmt::Display for SdJwtJson {
    /// The serialization, as JSON without insignificant whitespace.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.jws, f)
    }
}

impl FromStr for SdJwtJson {
    type Err = SdJwtError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Serializes as the JSON object of the serialization, to embed it in another document. There
/// is no `Deserialize`, as for [`JsonJws`]: read the text with [`SdJwtJson::parse`].
///
/// ```compile_fail,E0277
/// fn deserializes<T: serde::de::DeserializeOwned>() {}
/// deserializes::<identity_kit::sd_jwt_vc::SdJwtJson>();
/// ```
impl Serialize for SdJwtJson {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.jws.serialize(serializer)
    }
}
