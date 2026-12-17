//! Issuing an SD-JWT: choosing which claims are selectively disclosable (RFC 9901 §4.2).

use core::fmt;

use serde_json::{Map, Value};

use super::sd_jwt::check_distinct;
use super::sd_jwt::{ELLIPSIS_KEY, SD_KEY};
use super::validation::same_key;
use super::{ClaimPath, Disclosure, HashAlgorithm, SdJwt, SdJwtError, SdJwtJson};
use crate::jose::{
    JsonJws, JwsError, JwsHeader, Signer, base64url, encode_compact, encode_json,
    nests_deeper_than, write_header,
};
use crate::resolver::{KeyReference, header_leaf_and_key_set};

/// Turns a claims set into an SD-JWT payload and its disclosures: the claims at the paths
/// given to [`conceal`](Self::conceal) are replaced by digests, children before parents, so
/// that concealing a claim and a claim inside it yields recursive disclosures.
///
/// Salts are 128 bits from the operating system's random number generator unless
/// [`with_salt_generator`](Self::with_salt_generator) substitutes a source; decoy digests,
/// when asked for, are added to every `_sd` array, which is then sorted.
///
/// # Examples
///
/// The structure of RFC 9901 §6.3: `address` is selectively disclosable, and so is each of its
/// members.
///
/// ```
/// use identity_kit::sd_jwt_vc::SdJwtBuilder;
/// use serde_json::json;
///
/// let claims = json!({
///   "sub": "6c5c0a49-b589-431d-bae7-219122a9ec2c",
///   "address": {
///     "street_address": "Schulstr. 12",
///     "locality": "Schulpforta",
///     "region": "Sachsen-Anhalt",
///     "country": "DE"
///   }
/// });
/// let encoded = SdJwtBuilder::new(claims.as_object().unwrap().clone())
///     .conceal(["address"])
///     .conceal(["address", "street_address"])
///     .conceal(["address", "locality"])
///     .conceal(["address", "region"])
///     .conceal(["address", "country"])
///     .encode()?;
/// assert_eq!(encoded.disclosures.len(), 5);
/// assert_eq!(encoded.payload["_sd"].as_array().unwrap().len(), 1);
/// assert_eq!(encoded.payload["_sd_alg"], "sha-256");
/// assert!(!encoded.payload.contains_key("address"));
/// let address = encoded.disclosures.iter().find(|d| d.name() == Some("address")).unwrap();
/// assert_eq!(address.value()["_sd"].as_array().unwrap().len(), 4);
/// # Ok::<(), identity_kit::sd_jwt_vc::SdJwtError>(())
/// ```
pub struct SdJwtBuilder {
    claims: Map<String, Value>,
    concealed: Vec<ClaimPath>,
    decoys: usize,
    alg: HashAlgorithm,
    salts: Box<dyn FnMut() -> Result<String, SdJwtError> + Send>,
}

impl SdJwtBuilder {
    /// The deepest nesting of objects and arrays [`encode`](Self::encode) accepts, counting the
    /// claims set itself: a claim value may sit inside 63 more containers.
    ///
    /// The parsers of this crate read at most 128 nested containers (`serde_json`'s default),
    /// and concealment, disclosures and the payload add a few around a claim value, so a
    /// claims set within this limit always processes back; one beyond it might not.
    /// [`SdJwt::process`](super::SdJwt::process) enforces the same limit on the claims it
    /// reassembles from the payload and the disclosures.
    pub const MAX_DEPTH: usize = 64;

    /// A builder over `claims`, nothing concealed yet.
    pub fn new(claims: Map<String, Value>) -> Self {
        Self {
            claims,
            concealed: Vec::new(),
            decoys: 0,
            alg: HashAlgorithm::default(),
            salts: Box::new(random_salt),
        }
    }

    /// This builder concealing the claim at `path`: an object property or an array element,
    /// with `()` in the path standing for every element of an array.
    #[must_use]
    pub fn conceal(mut self, path: impl Into<ClaimPath>) -> Self {
        self.concealed.push(path.into());
        self
    }

    /// This builder adding `count` decoy digests to every `_sd` array.
    #[must_use]
    pub fn with_decoys(mut self, count: usize) -> Self {
        self.decoys = count;
        self
    }

    /// This builder hashing with `alg`.
    #[must_use]
    pub fn with_hash_algorithm(mut self, alg: HashAlgorithm) -> Self {
        self.alg = alg;
        self
    }

    /// This builder taking its salts from `salts`, one call per disclosure and decoy, in
    /// document order with the members of an object or array before the object or array
    /// itself.
    #[must_use]
    pub fn with_salt_generator(
        mut self,
        mut salts: impl FnMut() -> String + Send + 'static,
    ) -> Self {
        self.salts = Box::new(move || Ok(salts()));
        self
    }

    /// The claims.
    pub fn claims(&self) -> &Map<String, Value> {
        &self.claims
    }

    /// The paths to conceal.
    pub fn concealed(&self) -> &[ClaimPath] {
        &self.concealed
    }

    /// The payload and the disclosures, unsigned.
    ///
    /// # Errors
    ///
    /// [`SdJwtError::NoSuchClaim`] when a path selects nothing, [`SdJwtError::NotConcealable`]
    /// for `_sd` or `...`, [`SdJwtError::Payload`] when the claims already use `_sd` or
    /// `_sd_alg`, [`SdJwtError::TooDeep`] when they nest deeper than
    /// [`MAX_DEPTH`](Self::MAX_DEPTH), [`SdJwtError::Randomness`] when the operating system
    /// provides no randomness for a salt.
    pub fn encode(mut self) -> Result<Encoded, SdJwtError> {
        if self.claims.contains_key(HashAlgorithm::CLAIM) {
            return Err(SdJwtError::payload("the claims already carry `_sd_alg`"));
        }
        if self
            .claims
            .values()
            .any(|value| nests_deeper_than(value, Self::MAX_DEPTH - 1))
        {
            return Err(SdJwtError::TooDeep {
                max: Self::MAX_DEPTH,
            });
        }
        let mut matched = vec![false; self.concealed.len()];
        let mut disclosures = Vec::new();
        let mut payload = self.object(
            self.claims.clone(),
            &ClaimPath::root(),
            &mut matched,
            &mut disclosures,
        )?;
        if let Some(unmatched) = matched.iter().position(|m| !m) {
            return Err(SdJwtError::NoSuchClaim(self.concealed[unmatched].clone()));
        }
        if !disclosures.is_empty() || payload.contains_key(SD_KEY) {
            payload.insert(
                HashAlgorithm::CLAIM.to_owned(),
                Value::String(self.alg.name().to_owned()),
            );
        }
        Ok(Encoded {
            payload,
            disclosures,
        })
    }

    /// The SD-JWT: the payload signed under `header` with `signer`, with every disclosure.
    ///
    /// # Errors
    ///
    /// As [`encode`](Self::encode), or [`SdJwtError::Jws`] when signing fails.
    ///
    /// # Panics
    ///
    /// Never: the payload is a JSON object, and the JWS one this function has just encoded.
    pub async fn sign(self, header: &JwsHeader, signer: &dyn Signer) -> Result<SdJwt, SdJwtError> {
        let encoded = self.encode()?;
        let payload = serde_json::to_vec(&encoded.payload).expect("a JSON object serializes");
        let jwt = encode_compact(header, &payload, signer).await?;
        Ok(SdJwt::new(
            crate::vc::Jwt::new(jwt).expect("a freshly encoded JWS decodes"),
            encoded.disclosures,
        ))
    }

    /// The SD-JWT in the general JWS JSON Serialization (RFC 9901 §8.3): the payload signed
    /// once with each of `signers` under its header, with every disclosure. Each signature has
    /// its own `alg` and `kid`, so one credential can be signed in several algorithms.
    ///
    /// One signer gives the general syntax with one signature;
    /// [`SdJwtJson::into_flattened`] makes it the flattened one (§8.2).
    ///
    /// The headers and the disclosures are checked before the first signer is asked to sign,
    /// so that a call refused for them has used no key, and so that what comes out is an
    /// SD-JWT a validator of this crate does not refuse for them. Each header is checked as
    /// it is written and a validator reads it back, a `kid` or `jwk` under `additional` as
    /// the field it is:
    ///
    /// - every header has the same `typ`, or none has one;
    /// - of several signers, each header names its key: a `kid`, or a `jwk`, `x5c` or `jku`
    ///   that a validator reads as a key reference ([`KeyReference::header_candidates`]), and
    ///   no two name the same one: the same `kid`, whatever else the headers carry, the same key
    ///   by value (whatever else the two `jwk`s say), the same first certificate, or, without a
    ///   `kid`, the same `jku`. A second signature with a key adds nothing to the first, and
    ///   validation refuses it by the same rule. A [`Signer`] does not expose its key, so two
    ///   headers that name one key differently are not noticed here;
    /// - no header has `crit`, `disclosures` or `kb_jwt`;
    /// - no two disclosures are the same, as two equal values concealed with one salt would
    ///   be: a parser refuses a disclosure given twice.
    ///
    /// What a `kid` names is the application's to say, so a `kid` is accepted as it is.
    /// Whether a validator can resolve it is up to that validator's resolvers: the SD-JWT VC
    /// validator of this crate, for one, identifies the issuer of an SD-JWT without `iss` by
    /// an `x5c` chain alone, and refuses one whose headers name their keys otherwise.
    ///
    /// A signer that fails may follow signers that have signed; their signatures are dropped
    /// with the error.
    ///
    /// # Errors
    ///
    /// As [`encode`](Self::encode), or [`SdJwtError::Jws`] with what
    /// [`encode_json`](crate::jose::encode_json) refuses: no signer, too many, a header whose
    /// `alg` is not its signer's or with `crit`, a signer that fails. [`SdJwtError::Format`]
    /// for headers the list above refuses, and [`SdJwtError::DuplicateDisclosure`] for a
    /// disclosure made twice.
    ///
    /// [`KeyReference::header_candidates`]: crate::resolver::KeyReference::header_candidates
    ///
    /// # Panics
    ///
    /// Never: the payload is a JSON object.
    pub async fn sign_json(
        self,
        signers: &[(&JwsHeader, &dyn Signer)],
    ) -> Result<SdJwtJson, SdJwtError> {
        if signers.len() > JsonJws::MAX_SIGNATURES {
            return Err(JwsError::TooManySignatures {
                count: signers.len(),
                max: JsonJws::MAX_SIGNATURES,
            }
            .into());
        }
        check_json_headers(signers)?;
        let encoded = self.encode()?;
        check_distinct(&encoded.disclosures)?;
        let payload = serde_json::to_vec(&encoded.payload).expect("a JSON object serializes");
        let jws = encode_json(&payload, signers).await?;
        SdJwtJson::assemble(jws, encoded.disclosures, None)
    }

    /// Whether `path` is to be concealed, marking the pattern that matched it.
    fn is_concealed(&self, path: &ClaimPath, matched: &mut [bool]) -> bool {
        let mut concealed = false;
        for (i, pattern) in self.concealed.iter().enumerate() {
            if pattern.matches(path) {
                matched[i] = true;
                concealed = true;
            }
        }
        concealed
    }

    fn value(
        &mut self,
        value: Value,
        path: &ClaimPath,
        matched: &mut [bool],
        disclosures: &mut Vec<Disclosure>,
    ) -> Result<Value, SdJwtError> {
        match value {
            Value::Object(object) => self
                .object(object, path, matched, disclosures)
                .map(Value::Object),
            Value::Array(array) => self
                .array(array, path, matched, disclosures)
                .map(Value::Array),
            other => Ok(other),
        }
    }

    fn object(
        &mut self,
        object: Map<String, Value>,
        path: &ClaimPath,
        matched: &mut [bool],
        disclosures: &mut Vec<Disclosure>,
    ) -> Result<Map<String, Value>, SdJwtError> {
        if object.contains_key(SD_KEY) {
            return Err(SdJwtError::payload(format!(
                "the object at {path} already carries `_sd`"
            )));
        }
        let mut out = Map::new();
        let mut digests = Vec::new();
        for (name, value) in object {
            let child = path.join(name.as_str());
            let value = self.value(value, &child, matched, disclosures)?;
            if !self.is_concealed(&child, matched) {
                out.insert(name, value);
                continue;
            }
            if name == SD_KEY || name == ELLIPSIS_KEY {
                return Err(SdJwtError::NotConcealable {
                    path: child,
                    reason: format!("`{name}` is reserved"),
                });
            }
            let disclosure = Disclosure::property((self.salts)()?, name, value);
            digests.push(disclosure.digest(self.alg));
            disclosures.push(disclosure);
        }
        if !digests.is_empty() {
            for _ in 0..self.decoys {
                digests.push(self.alg.digest((self.salts)()?.as_bytes()));
            }
            digests.sort_unstable();
            out.insert(
                SD_KEY.to_owned(),
                Value::Array(digests.into_iter().map(Value::String).collect()),
            );
        }
        Ok(out)
    }

    fn array(
        &mut self,
        array: Vec<Value>,
        path: &ClaimPath,
        matched: &mut [bool],
        disclosures: &mut Vec<Disclosure>,
    ) -> Result<Vec<Value>, SdJwtError> {
        let mut out = Vec::with_capacity(array.len());
        for (i, element) in array.into_iter().enumerate() {
            let child = path.join(i);
            let element = self.value(element, &child, matched, disclosures)?;
            if !self.is_concealed(&child, matched) {
                out.push(element);
                continue;
            }
            let disclosure = Disclosure::element((self.salts)()?, element);
            let mut placeholder = Map::new();
            placeholder.insert(
                ELLIPSIS_KEY.to_owned(),
                Value::String(disclosure.digest(self.alg)),
            );
            disclosures.push(disclosure);
            out.push(Value::Object(placeholder));
        }
        Ok(out)
    }
}

impl fmt::Debug for SdJwtBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SdJwtBuilder")
            .field("claims", &self.claims)
            .field("concealed", &self.concealed)
            .field("decoys", &self.decoys)
            .field("alg", &self.alg)
            .finish_non_exhaustive()
    }
}

/// 128 bits of operating system randomness, base64url-encoded.
fn random_salt() -> Result<String, SdJwtError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| SdJwtError::Randomness(Box::new(e)))?;
    Ok(base64url::encode(&bytes))
}

/// The output of [`SdJwtBuilder::encode`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Encoded {
    /// The issuer-signed JWT payload, digests in place, with `_sd_alg` when anything is
    /// concealed.
    pub payload: Map<String, Value>,
    /// The disclosures, in the order their claims were concealed.
    pub disclosures: Vec<Disclosure>,
}

/// Whether the headers `a` and `b` of two signatures over one payload name one key: the same
/// `kid`, the same key by value (whatever else the two `jwk`s say), the same first
/// certificate, or, without a `kid`, the same `jku`. An `x5c` or a `jku` that makes no key
/// reference ([`KeyReference::header_candidates`]) names no key here either. The headers are
/// read as a validator reads them: a `kid` or `jwk` under `additional` is not one.
///
/// A `kid` is the first reference a header makes ([`KeyReference::header_candidates`]), so
/// one `kid` is one key, whatever else either header carries. The same key by other names
/// (two `kid`s of one key, a certificate and a key by value) needs the key to tell.
///
/// [`SdJwtBuilder::sign_json`] refuses such headers, and the validator refuses them before
/// it looks up a key: one rule for both, so that the builder does not write what the
/// validator refuses.
///
/// [`KeyReference::header_candidates`]: crate::resolver::KeyReference::header_candidates
pub(super) fn name_one_key(a: &JwsHeader, b: &JwsHeader) -> bool {
    fn same<T: PartialEq>(x: Option<&T>, y: Option<&T>) -> bool {
        x.is_some() && x == y
    }
    let ((leaf_a, set_a), (leaf_b, set_b)) =
        (header_leaf_and_key_set(a), header_leaf_and_key_set(b));
    same(a.kid.as_ref(), b.kid.as_ref())
        || matches!((&a.jwk, &b.jwk), (Some(x), Some(y)) if same_key(x, y))
        || same(leaf_a.as_ref(), leaf_b.as_ref())
        || (same(set_a.as_ref(), set_b.as_ref()) && a.kid.is_none() && b.kid.is_none())
}

/// Checks the headers of [`SdJwtBuilder::sign_json`], as it documents, each as
/// [`encode_json`](crate::jose::encode_json) writes it and a validator reads it back.
fn check_json_headers(signers: &[(&JwsHeader, &dyn Signer)]) -> Result<(), SdJwtError> {
    let headers = signers
        .iter()
        .map(|(header, _)| write_header(header).map(|(_, read)| read))
        .collect::<Result<Vec<_>, _>>()?;
    for (index, header) in headers.iter().enumerate() {
        for name in [SdJwtJson::DISCLOSURES, SdJwtJson::KB_JWT] {
            if header.additional.contains_key(name) {
                return Err(SdJwtError::Format(format!(
                    "`{name}` in the protected header of signature {index}; it is an \
                     unprotected header parameter"
                )));
            }
        }
        if headers[0].typ != header.typ {
            return Err(SdJwtError::Format(format!(
                "the headers of signatures 0 and {index} differ in `typ`"
            )));
        }
        if headers.len() == 1 {
            continue;
        }
        if header.kid.is_none() {
            // What a `kid` names is the application's to say; any other parameter is read
            // as a validator reads it, so an empty `x5c` or a `jku` that is no URL names none.
            if let Err(error) = KeyReference::header_candidates(header, None) {
                return Err(SdJwtError::Format(format!(
                    "the header of signature {index} names no key ({error}); of several \
                     signatures, each names its own"
                )));
            }
        }
        if let Some(first) = headers[..index]
            .iter()
            .position(|other| name_one_key(other, header))
        {
            return Err(SdJwtError::Format(format!(
                "the headers of signatures {first} and {index} name the same key"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;

    use serde_json::json;

    use super::*;

    /// A builder whose salts come from a random number generator that fails.
    fn without_randomness(claims: &Value) -> SdJwtBuilder {
        let mut builder = SdJwtBuilder::new(claims.as_object().unwrap().clone());
        builder.salts = Box::new(|| {
            Err(SdJwtError::Randomness(Box::new(std::io::Error::other(
                "no entropy",
            ))))
        });
        builder
    }

    #[test]
    fn a_failing_random_number_generator_is_an_error() {
        let claims = json!({"given_name": "Erika", "nationalities": ["DE"]});
        for builder in [
            without_randomness(&claims).conceal(["given_name"]),
            without_randomness(&claims).conceal(crate::claim_path!["nationalities", 0]),
        ] {
            let error = builder.encode().unwrap_err();
            assert!(matches!(error, SdJwtError::Randomness(_)), "{error:?}");
            assert_eq!(error.to_string(), "cannot generate a salt: no entropy");
            assert!(error.source().unwrap().is::<std::io::Error>());
        }
        // Without a disclosure there is no salt to draw, nor a decoy.
        let encoded = without_randomness(&claims).with_decoys(2).encode().unwrap();
        assert_eq!(Value::Object(encoded.payload), claims);
    }

    #[test]
    fn decoys_draw_salts_too() {
        let mut calls = 0;
        let mut builder = SdJwtBuilder::new(json!({"a": 1}).as_object().unwrap().clone())
            .conceal(["a"])
            .with_decoys(1);
        builder.salts = Box::new(move || {
            calls += 1;
            if calls == 1 {
                Ok("salt".to_owned())
            } else {
                Err(SdJwtError::Randomness(Box::new(std::io::Error::other(
                    "no entropy",
                ))))
            }
        });
        assert!(matches!(builder.encode(), Err(SdJwtError::Randomness(_))));
    }
}
