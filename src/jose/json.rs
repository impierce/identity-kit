//! The JWS JSON Serialization (RFC 7515 §7.2): one payload under one signature or several, as a
//! JSON object.

use core::fmt;
use core::str::FromStr;
use std::sync::Arc;

use serde::{Serialize, Serializer};
use serde_json::{Map, Value};

use super::compact::header_from_value;
use super::strict_json::nests_deeper_than;
use super::{CompactJws, Jwk, JwsAlgorithm, JwsError, JwsHeader, Signer, base64url, strict_json};
use crate::cause::quoted;

/// A JWS in the JWS JSON Serialization (RFC 7515 §7.2), decoded but not verified: a payload and
/// the signatures over it, each with a protected header of its own.
///
/// The general syntax (§7.2.1) holds the signatures in `signatures`, the flattened syntax
/// (§7.2.2) the members of its only signature next to `payload`. [`parse`](Self::parse) reads
/// both and remembers which one it read; [`into_general`](Self::into_general) and
/// [`into_flattened`](Self::into_flattened) change it.
///
/// Every signature is over `protected || '.' || payload`, the signing input of the compact
/// serialization with the same protected header, so each one is also a compact JWS:
/// [`JsonSignature::decode`] to verify it, [`JsonSignature::to_compact`] to convert it.
///
/// # What `parse` refuses
///
/// Parsing is stricter than RFC 7515 asks, since this is the input of signature validation:
///
/// - An object that names a member twice: anywhere in the document, a member this type does
///   not know included, and in a decoded protected header. JSON parsers disagree on which of
///   the two they return, and two parties must not read one JWS differently. The payload is
///   not read here; what reads it decides about its member names.
/// - A `payload` that is missing (a detached payload, RFC 7515 Appendix F), or `b64: false`
///   (RFC 7797), which would make `payload` something else than base64url. `b64: true` is
///   what a JWS without `b64` is, and accepted as long as no `crit` names it: this crate
///   refuses every `crit` when a signature is [decoded](JsonSignature::decode).
/// - `signatures` next to the `protected`, `header` or `signature` of the flattened syntax
///   (§7.2.2), neither of them, an empty `signatures`, or more than
///   [`MAX_SIGNATURES`](Self::MAX_SIGNATURES) of them. The bound is held while the text is
///   read: the signatures beyond it are counted and not built.
/// - A signature without a protected header that carries `alg`. RFC 7515 lets `alg` stand in
///   the unprotected header; then no signature covers the algorithm it is to be verified with.
/// - A `protected` or `header` that is present and empty (§7.2.1 has them absent then; so
///   `"header": {}` is refused), and a Header Parameter in both of them (§7.2.1: the names
///   must be disjoint).
/// - `crit` or `b64` in an unprotected header: both must be integrity-protected (RFC 7515
///   §4.1.11, RFC 7797 §3).
/// - An unprotected header of the flattened syntax that nests more containers deep than the
///   general syntax can hold, so that [`into_general`](Self::into_general) writes a JWS this
///   function reads.
///
/// Members this type does not know, at the top level and in a signature, are ignored as §7.2.1
/// requires: they are held to the rule on repeated names, and neither built nor kept. A
/// signature in an algorithm this crate does not know parses, so that the others can be
/// verified: its [`alg`](JsonSignature::alg) is `None`.
///
/// # Examples
///
/// ```
/// use identity_kit::jose::{JsonJws, JwsAlgorithm};
///
/// // RFC 7515 Appendix A.7.
/// let jws = JsonJws::parse(
///     r#"{
///       "payload": "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ",
///       "protected": "eyJhbGciOiJFUzI1NiJ9",
///       "header": {"kid": "e9bc097a-ce51-4036-9562-d2ade882db0d"},
///       "signature": "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q"
///     }"#,
/// )?;
/// assert!(jws.is_flattened());
/// let [signature] = jws.signatures() else { unreachable!() };
/// assert_eq!(signature.alg(), Some(JwsAlgorithm::ES256));
/// // The `kid` is in the unprotected header, which no signature covers.
/// assert_eq!(signature.protected_kid(), None);
/// assert_eq!(signature.unprotected_kid(), Some("e9bc097a-ce51-4036-9562-d2ade882db0d"));
/// assert!(signature.decode()?.as_str().starts_with("eyJhbGciOiJFUzI1NiJ9."));
/// # Ok::<(), identity_kit::jose::JwsError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonJws {
    payload: Arc<str>,
    decoded: Vec<u8>,
    signatures: Vec<JsonSignature>,
    flattened: bool,
}

/// One signature of a [`JsonJws`] with its headers (RFC 7515 §7.2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonSignature {
    payload: Arc<str>,
    protected: String,
    protected_header: Map<String, Value>,
    unprotected: Map<String, Value>,
    signature: Vec<u8>,
}

fn invalid(reason: impl Into<String>) -> JwsError {
    JwsError::InvalidJsonSerialization {
        reason: reason.into(),
        source: None,
    }
}

fn invalid_header(reason: impl Into<String>) -> JwsError {
    JwsError::InvalidHeader {
        reason: reason.into(),
        source: None,
    }
}

impl JsonJws {
    /// The most signatures a JWS may carry: more than any credential needs, and few enough
    /// that validating each of them, a key lookup included, stays cheap.
    pub const MAX_SIGNATURES: usize = 8;

    /// The deepest an unprotected header may nest, itself counted: what the general syntax
    /// holds within the 127 nested containers `serde_json` reads, under the top-level object,
    /// `signatures` and the signature's object.
    const MAX_HEADER_DEPTH: usize = 124;

    /// Decodes a JWS in the general or the flattened JWS JSON Serialization, without verifying
    /// anything.
    ///
    /// # Errors
    ///
    /// A [`JwsError`] for what the [type documentation](Self#what-parse-refuses) lists, and for
    /// a member that is not of its type or not base64url.
    pub fn parse(json: &str) -> Result<Self, JwsError> {
        Self::parse_noting(json, &[]).map(|(jws, _)| jws)
    }

    /// [`parse`](Self::parse), with the first of `names` that is a member of the JWS or of one
    /// of its signatures. This type knows none of them, so they are ignored and not kept;
    /// what the JWS carries may know that such a member is in the wrong place.
    pub(crate) fn parse_noting<'a>(
        json: &str,
        names: &[&'a str],
    ) -> Result<(Self, Option<&'a str>), JwsError> {
        // The text is read twice: once without building anything, for repeated names and the
        // number of signatures, and once to build the members this type knows.
        match strict_json::check(json.as_bytes(), Some(("signatures", Self::MAX_SIGNATURES))) {
            Ok(()) => {}
            Err(strict_json::CheckError::TooMany(count)) => {
                return Err(JwsError::TooManySignatures {
                    count,
                    max: Self::MAX_SIGNATURES,
                });
            }
            Err(strict_json::CheckError::Json(e)) => {
                return Err(JwsError::InvalidJsonSerialization {
                    reason: "not JSON with every member named once".to_owned(),
                    source: Some(e),
                });
            }
        }
        let value = strict_json::members(
            json.as_bytes(),
            &["payload", "protected", "header", "signature"],
            ("signatures", &["protected", "header", "signature"]),
            names,
        )
        .map_err(|e| JwsError::InvalidJsonSerialization {
            reason: "not JSON".to_owned(),
            source: Some(e),
        })?;
        let Value::Object(mut object) = value else {
            return Err(invalid("not a JSON object"));
        };
        let mut noted = names
            .iter()
            .copied()
            .find(|name| object.contains_key(*name));
        let payload = match object.swap_remove("payload") {
            Some(Value::String(payload)) => payload,
            Some(_) => return Err(invalid("`payload` is not a string")),
            None => return Err(invalid("no `payload`")),
        };
        let decoded = base64url::decode(&payload)
            .map_err(|_| JwsError::InvalidBase64Url { part: "payload" })?;
        let payload: Arc<str> = payload.into();
        let flattened = ["protected", "header", "signature"]
            .iter()
            .any(|member| object.contains_key(*member));
        // The general syntax nests a signature two containers deeper than the flattened one,
        // in `signatures` and an object of its own: an unprotected header this parser would
        // not read there is refused here too, so that `into_general` writes what it reads.
        if flattened
            && object
                .get("header")
                .is_some_and(|header| nests_deeper_than(header, Self::MAX_HEADER_DEPTH))
        {
            return Err(invalid(format!(
                "the unprotected header nests more than {} containers deep",
                Self::MAX_HEADER_DEPTH
            )));
        }
        let entries = match object.swap_remove("signatures") {
            Some(_) if flattened => {
                return Err(invalid(
                    "`signatures` next to the members of the flattened syntax",
                ));
            }
            Some(Value::Array(entries)) => entries,
            Some(_) => return Err(invalid("`signatures` is not an array")),
            None if flattened => vec![Value::Object(object)],
            None => return Err(invalid("neither `signatures` nor `signature`")),
        };
        if entries.is_empty() {
            return Err(invalid("`signatures` is empty"));
        }
        let mut signatures = Vec::with_capacity(entries.len());
        for entry in entries {
            if noted.is_none()
                && let Value::Object(entry) = &entry
            {
                noted = names.iter().copied().find(|name| entry.contains_key(*name));
            }
            signatures.push(JsonSignature::from_value(entry, &payload)?);
        }
        Ok((
            Self {
                payload,
                decoded,
                signatures,
                flattened,
            },
            noted,
        ))
    }

    /// `jws` in the flattened syntax, with no unprotected header.
    ///
    /// # Errors
    ///
    /// [`JwsError::InvalidHeader`] when the protected header of `jws` names a parameter twice,
    /// which [`CompactJws::decode`] reads as RFC 7515 §4 permits and this type refuses.
    pub fn from_compact(jws: &CompactJws) -> Result<Self, JwsError> {
        let mut parts = jws.as_str().split('.');
        let (Some(protected), Some(payload)) = (parts.next(), parts.next()) else {
            unreachable!("a decoded compact JWS has three parts")
        };
        let payload: Arc<str> = payload.into();
        let signature = JsonSignature::new(
            &payload,
            protected.to_owned(),
            Map::new(),
            jws.signature().to_vec(),
        )?;
        Ok(Self {
            payload,
            decoded: jws.payload().to_vec(),
            signatures: vec![signature],
            flattened: true,
        })
    }

    /// The payload, decoded.
    pub fn payload(&self) -> &[u8] {
        &self.decoded
    }

    /// The signatures, in the order of the serialization; never empty.
    pub fn signatures(&self) -> &[JsonSignature] {
        &self.signatures
    }

    /// The first signature: the only one of the flattened syntax.
    pub fn first_signature(&self) -> &JsonSignature {
        &self.signatures[0]
    }

    /// Whether this JWS serializes to the flattened syntax (§7.2.2).
    pub const fn is_flattened(&self) -> bool {
        self.flattened
    }

    /// This JWS in the general syntax (§7.2.1).
    #[must_use]
    pub fn into_general(mut self) -> Self {
        self.flattened = false;
        self
    }

    /// This JWS in the flattened syntax (§7.2.2).
    ///
    /// # Errors
    ///
    /// [`JwsError::TooManySignatures`] when it has more than one signature.
    pub fn into_flattened(mut self) -> Result<Self, JwsError> {
        if self.signatures.len() > 1 {
            return Err(JwsError::TooManySignatures {
                count: self.signatures.len(),
                max: 1,
            });
        }
        self.flattened = true;
        Ok(self)
    }

    /// Sets the parameter `name` of the unprotected header of the signature at `index` to
    /// `value`; the value it replaced, if any.
    ///
    /// No signature covers an unprotected header, so this changes none.
    ///
    /// # Errors
    ///
    /// [`JwsError::InvalidJsonSerialization`] when there is no signature at `index`,
    /// [`JwsError::DuplicateHeaderParameter`] when the protected header of that signature has
    /// `name`, and [`JwsError::InvalidJsonSerialization`] for `crit` and `b64`, which must be
    /// integrity-protected, and for a value that nests more than 123 containers deep, which
    /// the parser would not read back. The header is left as it was.
    pub fn set_unprotected(
        &mut self,
        index: usize,
        name: impl Into<String>,
        value: Value,
    ) -> Result<Option<Value>, JwsError> {
        let signature = self
            .signatures
            .get_mut(index)
            .ok_or_else(|| invalid(format!("no signature at index {index}")))?;
        let name = name.into();
        check_unprotected(&signature.protected_header, &name)?;
        // The header object is one container more.
        if nests_deeper_than(&value, Self::MAX_HEADER_DEPTH - 1) {
            return Err(invalid(format!(
                "the value of `{name}` nests more than {} containers deep; the unprotected \
                 header would nest more than {}, and the JWS would not parse",
                Self::MAX_HEADER_DEPTH - 1,
                Self::MAX_HEADER_DEPTH
            )));
        }
        Ok(signature.unprotected.insert(name, value))
    }

    /// Removes the parameter `name` from the unprotected header of the signature at `index`;
    /// its value, if the signature and the parameter were there.
    pub fn remove_unprotected(&mut self, index: usize, name: &str) -> Option<Value> {
        self.signatures
            .get_mut(index)?
            .unprotected
            .shift_remove(name)
    }

    /// Removes the signature at `index`, with its headers; the signature removed. The others
    /// keep their order. No signature covers another, so the ones that stay verify as before.
    ///
    /// There is no way to add a signature to a JWS or to reorder its signatures: sign the
    /// payload with every signer at once ([`encode_json`]).
    ///
    /// # Errors
    ///
    /// [`JwsError::InvalidJsonSerialization`] when there is no signature at `index`, or when
    /// it is the only one: a JWS has at least one signature.
    pub fn remove_signature(&mut self, index: usize) -> Result<JsonSignature, JwsError> {
        if index >= self.signatures.len() {
            return Err(invalid(format!("no signature at index {index}")));
        }
        if self.signatures.len() == 1 {
            return Err(invalid("the only signature of a JWS cannot be removed"));
        }
        Ok(self.signatures.remove(index))
    }

    /// The JSON object of this serialization.
    fn to_value(&self) -> Value {
        let mut object = Map::new();
        object.insert(
            "payload".to_owned(),
            Value::String(self.payload.to_string()),
        );
        match self.signatures.as_slice() {
            [signature] if self.flattened => object.extend(signature.members()),
            signatures => {
                let signatures = signatures
                    .iter()
                    .map(|signature| Value::Object(signature.members()))
                    .collect();
                object.insert("signatures".to_owned(), Value::Array(signatures));
            }
        }
        Value::Object(object)
    }
}

/// Refuses `name` as a parameter of an unprotected header next to `protected`.
fn check_unprotected(protected: &Map<String, Value>, name: &str) -> Result<(), JwsError> {
    if protected.contains_key(name) {
        return Err(JwsError::DuplicateHeaderParameter(name.to_owned()));
    }
    if matches!(name, "crit" | "b64") {
        return Err(invalid(format!(
            "`{name}` in an unprotected header; it must be integrity-protected"
        )));
    }
    Ok(())
}

impl JsonSignature {
    /// The signature a member of `signatures`, or the flattened syntax, describes.
    fn from_value(entry: Value, payload: &Arc<str>) -> Result<Self, JwsError> {
        let Value::Object(mut object) = entry else {
            return Err(invalid("a member of `signatures` is not an object"));
        };
        let protected = match object.swap_remove("protected") {
            Some(Value::String(protected)) => protected,
            Some(_) => return Err(invalid("`protected` is not a string")),
            None => {
                return Err(invalid_header(
                    "no protected header; `alg` must be integrity-protected",
                ));
            }
        };
        let unprotected = match object.swap_remove("header") {
            None => Map::new(),
            Some(Value::Object(header)) if header.is_empty() => {
                return Err(invalid("`header` is empty; it must be absent then"));
            }
            Some(Value::Object(header)) => header,
            Some(_) => return Err(invalid("`header` is not an object")),
        };
        let signature = match object.swap_remove("signature") {
            Some(Value::String(signature)) => base64url::decode(&signature)
                .map_err(|_| JwsError::InvalidBase64Url { part: "signature" })?,
            Some(_) => return Err(invalid("`signature` is not a string")),
            None => return Err(invalid("no `signature`")),
        };
        Self::new(payload, protected, unprotected, signature)
    }

    /// A signature over `protected || '.' || payload`, both base64url, with its headers
    /// checked as [`JsonJws`] documents.
    fn new(
        payload: &Arc<str>,
        protected: String,
        unprotected: Map<String, Value>,
        signature: Vec<u8>,
    ) -> Result<Self, JwsError> {
        let protected_header = protected_header(&protected)?;
        for name in unprotected.keys() {
            check_unprotected(&protected_header, name)?;
        }
        Ok(Self {
            payload: Arc::clone(payload),
            protected,
            protected_header,
            unprotected,
            signature,
        })
    }

    /// The protected header as it was signed: base64url of its JSON.
    pub fn protected(&self) -> &str {
        &self.protected
    }

    /// The parameters of the protected header, which the signature covers.
    pub fn protected_header(&self) -> &Map<String, Value> {
        &self.protected_header
    }

    /// The parameters of the unprotected header, which no signature covers; empty when the
    /// signature has none.
    pub fn unprotected_header(&self) -> &Map<String, Value> {
        &self.unprotected
    }

    /// The `alg` of the protected header as written, whether or not this crate knows it.
    pub fn alg_name(&self) -> &str {
        self.protected_header
            .get("alg")
            .and_then(Value::as_str)
            .unwrap_or_default()
    }

    /// The algorithm of the signature, when it is one this crate knows.
    pub fn alg(&self) -> Option<JwsAlgorithm> {
        self.alg_name().parse().ok()
    }

    /// The `kid` of the protected header, when it is a string: the signature covers it.
    pub fn protected_kid(&self) -> Option<&str> {
        self.protected_header.get("kid").and_then(Value::as_str)
    }

    /// The `kid` of the unprotected header, when it is a string. No signature covers it:
    /// whoever handles the JWS can set it. The two headers never both have a `kid`.
    pub fn unprotected_kid(&self) -> Option<&str> {
        self.unprotected.get("kid").and_then(Value::as_str)
    }

    /// The signature, decoded.
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

    /// What the signature is over: `protected || '.' || payload` in ASCII (RFC 7515 §5.1).
    pub fn signing_input(&self) -> Vec<u8> {
        let mut input = Vec::with_capacity(self.protected.len() + 1 + self.payload.len());
        input.extend_from_slice(self.protected.as_bytes());
        input.push(b'.');
        input.extend_from_slice(self.payload.as_bytes());
        input
    }

    /// The compact serialization of this signature with the payload (RFC 7515 §7.1).
    ///
    /// # Errors
    ///
    /// [`JwsError::InvalidJsonSerialization`] when the signature has an unprotected header:
    /// the compact serialization has no place for one, and a JWS that names its key in an
    /// unprotected `kid`, say, would come out without it. [`decode`](Self::decode) gives the
    /// signed parts either way.
    pub fn to_compact(&self) -> Result<String, JwsError> {
        if let Some(name) = self.unprotected.keys().next() {
            return Err(invalid(format!(
                "{} in the unprotected header, which the compact serialization cannot carry",
                quoted(name)
            )));
        }
        Ok(self.signed_compact())
    }

    /// What the signature secures, in the compact serialization: the protected header, the
    /// payload and the signature. The unprotected header is not part of it.
    pub(crate) fn signed_compact(&self) -> String {
        format!(
            "{}.{}.{}",
            self.protected,
            self.payload,
            base64url::encode(&self.signature)
        )
    }

    /// What the signature secures as a compact JWS, decoded: what to
    /// [verify](CompactJws::verify) the signature with. Its
    /// [header](CompactJws::header) is the protected header; the unprotected header, which no
    /// signature covers, is not part of it.
    ///
    /// # Errors
    ///
    /// As [`CompactJws::decode`]: the protected header names an algorithm this crate does not
    /// know, or has `crit`. Such a signature cannot be verified here; the other signatures of
    /// the JWS can.
    pub fn decode(&self) -> Result<CompactJws, JwsError> {
        CompactJws::decode(&self.signed_compact())
    }

    /// The members of this signature in either syntax.
    fn members(&self) -> Map<String, Value> {
        let mut members = Map::new();
        members.insert(
            "protected".to_owned(),
            Value::String(self.protected.clone()),
        );
        if !self.unprotected.is_empty() {
            members.insert("header".to_owned(), Value::Object(self.unprotected.clone()));
        }
        members.insert(
            "signature".to_owned(),
            Value::String(base64url::encode(&self.signature)),
        );
        members
    }
}

impl fmt::Display for JsonJws {
    /// The serialization, as JSON without insignificant whitespace.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.to_value(), f)
    }
}

impl FromStr for JsonJws {
    type Err = JwsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Serializes as the JSON object of the serialization, to embed it in another document.
///
/// There is no `Deserialize`: by the time a deserializer hands over an object, it has already
/// settled which of two members with one name it returns. Read the text with
/// [`JsonJws::parse`].
///
/// ```compile_fail,E0277
/// fn deserializes<T: serde::de::DeserializeOwned>() {}
/// deserializes::<identity_kit::jose::JsonJws>();
/// ```
impl Serialize for JsonJws {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_value().serialize(serializer)
    }
}

/// The parameters of the protected header `protected` is the base64url of, checked as
/// [`JsonJws`] documents.
fn protected_header(protected: &str) -> Result<Map<String, Value>, JwsError> {
    let json = base64url::decode(protected).map_err(|_| JwsError::InvalidBase64Url {
        part: "protected header",
    })?;
    let header = match strict_json::from_slice(&json) {
        Ok(Value::Object(header)) => header,
        Ok(_) => return Err(invalid_header("not a JSON object")),
        Err(e) => {
            return Err(JwsError::InvalidHeader {
                reason: "not JSON with every parameter named once".to_owned(),
                source: Some(e),
            });
        }
    };
    match header.get("alg") {
        Some(Value::String(_)) => {}
        Some(other) => return Err(JwsError::UnsupportedAlgorithm(other.to_string())),
        None => {
            return Err(invalid_header(
                "no `alg` in the protected header; it must be integrity-protected",
            ));
        }
    }
    if header
        .get("b64")
        .is_some_and(|b64| b64 != &Value::Bool(true))
    {
        return Err(JwsError::UnencodedPayload);
    }
    Ok(header)
}

/// `header` as [`encode_json`] writes it, base64url-encoded, and as
/// [`JsonSignature::decode`] reads it back: a parameter under `additional` is held to the
/// rules of its field, and read into it.
///
/// # Errors
///
/// As [`encode_json`], for one header.
pub(crate) fn write_header(header: &JwsHeader) -> Result<(String, JwsHeader), JwsError> {
    // Serializing a header cannot fail: every field is a string, a list, a `Jwk` or a `Value`.
    let header_json = serde_json::to_vec(header).map_err(|e| JwsError::InvalidHeader {
        reason: "not serializable".to_owned(),
        source: Some(e),
    })?;
    let encoded = base64url::encode(&header_json);
    let written = protected_header(&encoded)?;
    if written.contains_key("b64") {
        return Err(invalid_header(
            "`b64` in a header; RFC 7797 §6 has `crit` name it, which this crate does not \
             write. Leave it out: the payload is base64url without it",
        ));
    }
    let read = header_from_value(Value::Object(written))?;
    if read.jwk.as_ref().is_some_and(Jwk::is_private) {
        return Err(invalid_header(
            "the `jwk` holds a private key; a header carries a public one (RFC 7515 §4.1.3)",
        ));
    }
    Ok((encoded, read))
}

/// Signs `payload` once with each of `signers` under its header, into the general JWS JSON
/// Serialization (RFC 7515 §7.2.1). Every header is protected; the signatures have no
/// unprotected header. One signer gives the general syntax with one signature too:
/// [`JsonJws::into_flattened`] makes it the flattened one.
///
/// Every header is checked, as it is written and as [`JsonSignature::decode`] reads it,
/// before the first signer is asked to sign: a refused header has used no key. A signer that
/// fails may follow signers that have signed; their signatures are dropped with the error.
///
/// # Errors
///
/// [`JwsError::InvalidJsonSerialization`] when `signers` is empty,
/// [`JwsError::TooManySignatures`] beyond [`JsonJws::MAX_SIGNATURES`],
/// [`JwsError::AlgorithmMismatch`] when a header's `alg` is not its signer's,
/// [`JwsError::UnencodedPayload`] for a header with `b64: false`,
/// [`JwsError::UnsupportedCritical`] for one with `crit`, which this crate would not read
/// back, [`JwsError::InvalidHeader`] for one that holds a parameter both in a field and under
/// `additional`, a registered parameter under `additional` that is not of its type or is
/// `null`, `b64`
/// (which RFC 7797 §6 has `crit` name) or a `jwk` with a private key, and
/// [`JwsError::Signer`] when a signer fails.
pub async fn encode_json(
    payload: &[u8],
    signers: &[(&JwsHeader, &dyn Signer)],
) -> Result<JsonJws, JwsError> {
    if signers.is_empty() {
        return Err(invalid("no signer"));
    }
    if signers.len() > JsonJws::MAX_SIGNATURES {
        return Err(JwsError::TooManySignatures {
            count: signers.len(),
            max: JsonJws::MAX_SIGNATURES,
        });
    }
    let mut protected = Vec::with_capacity(signers.len());
    for (header, signer) in signers {
        if header.alg != signer.alg() {
            return Err(JwsError::AlgorithmMismatch {
                header: header.alg,
                signer: signer.alg(),
            });
        }
        protected.push(write_header(header)?.0);
    }
    let encoded: Arc<str> = base64url::encode(payload).into();
    let mut signatures = Vec::with_capacity(signers.len());
    for ((_, signer), protected) in signers.iter().zip(protected) {
        let signing_input = format!("{protected}.{encoded}");
        let signature = signer
            .sign(signing_input.as_bytes())
            .await
            .map_err(JwsError::Signer)?;
        signatures.push(JsonSignature::new(
            &encoded,
            protected,
            Map::new(),
            signature,
        )?);
    }
    Ok(JsonJws {
        payload: encoded,
        decoded: payload.to_vec(),
        signatures,
        flattened: false,
    })
}
