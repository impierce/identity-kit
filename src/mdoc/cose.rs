//! COSE (RFC 9052), as far as an mdoc uses it: `COSE_Sign1` with an `x5chain` header (RFC
//! 9360) and `COSE_Key` for a P-256 or Ed25519 public key.

use super::cbor::Value;
use super::error::MdocError;
use crate::jose::{Jwk, JwsAlgorithm, JwsVerifier, Signer, VerificationError};

/// Common COSE header parameters (RFC 9052 §3.1) and `x5chain` (RFC 9360 §2).
const HEADER_ALG: u64 = 1;
const HEADER_CRIT: u64 = 2;
const HEADER_X5CHAIN: u64 = 33;

/// The JWS algorithm of a COSE algorithm identifier, for the algorithms ISO/IEC 18013-5 signs
/// with that this crate knows: ES256, ES384 and EdDSA (RFC 9053), and their fully-specified
/// counterparts ESP256, ESP384 and Ed25519 (RFC 9864).
fn algorithm(value: &Value) -> Result<JwsAlgorithm, MdocError> {
    match value.as_integer() {
        Some(-7 | -9) => Ok(JwsAlgorithm::ES256),
        Some(-35 | -51) => Ok(JwsAlgorithm::ES384),
        Some(-8 | -19) => Ok(JwsAlgorithm::EdDSA),
        Some(other) => Err(MdocError::UnsupportedCoseAlgorithm(other.to_string())),
        None => Err(MdocError::UnsupportedCoseAlgorithm(match value {
            Value::Text(name) => crate::cause::quoted(name).to_string(),
            _ => "of an invalid type".to_owned(),
        })),
    }
}

/// The COSE algorithm identifier of a JWS algorithm.
fn identifier(alg: JwsAlgorithm) -> Result<i64, MdocError> {
    match alg {
        JwsAlgorithm::ES256 => Ok(-7),
        JwsAlgorithm::EdDSA => Ok(-8),
        JwsAlgorithm::ES384 => Ok(-35),
        other => Err(MdocError::UnsupportedSigningAlgorithm(other)),
    }
}

/// A `COSE_Sign1` structure (RFC 9052 §4.2), untagged as ISO/IEC 18013-5 has it.
#[derive(Debug, Clone, PartialEq)]
pub struct CoseSign1 {
    /// The protected header as received: the signature covers these bytes.
    protected: Vec<u8>,
    algorithm: JwsAlgorithm,
    unprotected: Vec<(Value, Value)>,
    payload: Option<Vec<u8>>,
    signature: Vec<u8>,
}

impl CoseSign1 {
    /// Reads `value`, the member `within` names of a structure.
    pub(super) fn from_value(
        value: &Value,
        within: (&'static str, &'static str),
    ) -> Result<Self, MdocError> {
        let invalid = || MdocError::Member {
            structure: within.0,
            member: within.1,
        };
        let Some(
            [
                Value::Bytes(protected),
                Value::Map(unprotected),
                payload,
                Value::Bytes(signature),
            ],
        ) = value.as_array()
        else {
            return Err(invalid());
        };
        let payload = match payload {
            Value::Bytes(payload) => Some(payload.clone()),
            Value::Null => None,
            _ => return Err(invalid()),
        };
        // An empty header is a zero-length string (RFC 9052 §3), and has no `alg`.
        let header = if protected.is_empty() {
            Value::Map(Vec::new())
        } else {
            Value::from_slice(protected)?
        };
        let header = header
            .as_map()
            .ok_or(MdocError::Header("the protected header is not a map"))?;
        // "Labels in each of the maps MUST be unique" and occur in one of the two (RFC 9052 §3).
        if header
            .iter()
            .any(|(label, _)| parameter(unprotected, label).is_some())
        {
            return Err(MdocError::Header(
                "a parameter is in both the protected and the unprotected header",
            ));
        }
        let crit = Value::from(HEADER_CRIT);
        if parameter(header, &crit).is_some() || parameter(unprotected, &crit).is_some() {
            return Err(MdocError::Header("`crit` is not supported"));
        }
        let algorithm = parameter(header, &Value::from(HEADER_ALG))
            .ok_or(MdocError::Header("`alg` is not in the protected header"))
            .and_then(algorithm)?;
        Ok(Self {
            protected: protected.clone(),
            algorithm,
            unprotected: unprotected.clone(),
            payload,
            signature: signature.clone(),
        })
    }

    pub(super) fn to_value(&self) -> Value {
        Value::Array(vec![
            Value::Bytes(self.protected.clone()),
            Value::Map(self.unprotected.clone()),
            self.payload.clone().map_or(Value::Null, Value::Bytes),
            Value::Bytes(self.signature.clone()),
        ])
    }

    /// Signs `payload` with `signer`; `detached` leaves it out of the structure. The signer's
    /// certificate chain, if any, goes into the unprotected `x5chain`.
    pub(super) async fn sign(
        payload: Vec<u8>,
        detached: bool,
        chain: Option<&[Vec<u8>]>,
        signer: &(impl Signer + ?Sized),
    ) -> Result<Self, MdocError> {
        let algorithm = signer.alg();
        let protected = Value::Map(vec![(
            HEADER_ALG.into(),
            Value::from(identifier(algorithm)?),
        )])
        .to_vec();
        let signature = signer.sign(&sig_structure(&protected, &payload)).await?;
        // One certificate is a byte string, several are an array of them (RFC 9360 §2).
        let x5chain = match chain {
            None | Some([]) => None,
            Some([leaf]) => Some(Value::Bytes(leaf.clone())),
            Some(chain) => Some(Value::Array(
                chain.iter().cloned().map(Value::Bytes).collect(),
            )),
        };
        Ok(Self {
            protected,
            algorithm,
            unprotected: x5chain
                .map(|chain| (HEADER_X5CHAIN.into(), chain))
                .into_iter()
                .collect(),
            payload: (!detached).then_some(payload),
            signature,
        })
    }

    /// The algorithm of the protected header.
    pub fn algorithm(&self) -> JwsAlgorithm {
        self.algorithm
    }

    /// The certificate chain of the unprotected `x5chain` header parameter, the signer's
    /// certificate first, each DER-encoded; `None` without one or when it is not a chain.
    pub fn x5chain(&self) -> Option<Vec<Vec<u8>>> {
        match parameter(&self.unprotected, &Value::from(HEADER_X5CHAIN))? {
            Value::Bytes(leaf) => Some(vec![leaf.clone()]),
            Value::Array(chain) if !chain.is_empty() => chain
                .iter()
                .map(|certificate| certificate.as_bytes().map(<[u8]>::to_vec))
                .collect(),
            _ => None,
        }
    }

    /// The payload, unless it is detached.
    pub(super) fn payload(&self) -> Option<&[u8]> {
        self.payload.as_deref()
    }

    /// Verifies the signature over `payload` with `key`.
    pub(super) fn verify(
        &self,
        payload: &[u8],
        key: &Jwk,
        verifier: &impl JwsVerifier,
    ) -> Result<(), VerificationError> {
        verifier.verify(
            self.algorithm,
            &sig_structure(&self.protected, payload),
            &self.signature,
            key,
        )
    }
}

fn parameter<'a>(header: &'a [(Value, Value)], label: &Value) -> Option<&'a Value> {
    header
        .iter()
        .find(|(found, _)| found == label)
        .map(|(_, value)| value)
}

/// What a `COSE_Sign1` signature is over (RFC 9052 §4.4), without external data.
fn sig_structure(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    Value::Array(vec![
        "Signature1".into(),
        Value::Bytes(protected.to_vec()),
        Value::Bytes(Vec::new()),
        Value::Bytes(payload.to_vec()),
    ])
    .to_vec()
}

/// Labels and values of a `COSE_Key` (RFC 9052 §7.1, RFC 9053 §7).
const KEY_KTY: i64 = 1;
const KEY_ALG: i64 = 3;
const KEY_OPS: i64 = 4;
const KEY_CRV: i64 = -1;
const KEY_X: i64 = -2;
const KEY_Y: i64 = -3;
const KEY_D: i64 = -4;
const KTY_OKP: i64 = 1;
const KTY_EC2: i64 = 2;
const CRV_P256: i64 = 1;
const CRV_ED25519: i64 = 6;
const OP_VERIFY: i64 = 2;

/// The `COSE_Key` of `key`, a P-256 or Ed25519 key: its public part alone.
pub(super) fn key_to_cose(key: &Jwk) -> Result<Value, MdocError> {
    let entry = |label: i64, value: Value| (Value::from(label), value);
    match key.crv() {
        Some("P-256") => {
            let point = key.p256_public_bytes()?;
            Ok(Value::Map(vec![
                entry(KEY_KTY, KTY_EC2.into()),
                entry(KEY_CRV, CRV_P256.into()),
                entry(KEY_X, point[1..33].to_vec().into()),
                entry(KEY_Y, point[33..].to_vec().into()),
            ]))
        }
        Some("Ed25519") => Ok(Value::Map(vec![
            entry(KEY_KTY, KTY_OKP.into()),
            entry(KEY_CRV, CRV_ED25519.into()),
            entry(KEY_X, key.ed25519_public_bytes()?.to_vec().into()),
        ])),
        _ => Err(MdocError::DeviceKey("neither a P-256 nor an Ed25519 key")),
    }
}

/// The JWK of a `COSE_Key`, with what it restricts the key to.
pub(super) fn key_from_cose(value: &Value) -> Result<Jwk, MdocError> {
    let entries = value
        .as_map()
        .ok_or(MdocError::DeviceKey("not a COSE_Key map"))?;
    let get = |label: i64| parameter(entries, &Value::from(label));
    let integer = |label: i64| get(label).and_then(Value::as_integer);
    if get(KEY_D).is_some() {
        return Err(MdocError::DeviceKey("it holds a private key"));
    }
    let x = get(KEY_X)
        .and_then(Value::as_bytes)
        .ok_or(MdocError::DeviceKey("no x coordinate"))?;
    let mut key = match (integer(KEY_KTY), integer(KEY_CRV)) {
        (Some(KTY_EC2), Some(CRV_P256)) => {
            // `y` is the coordinate, or its sign for a compressed point (RFC 9053 §7.1.1).
            let (form, y): (u8, &[u8]) = match get(KEY_Y) {
                Some(Value::Bytes(y)) => (4, y),
                Some(Value::Bool(odd)) => (2 + u8::from(*odd), &[]),
                _ => return Err(MdocError::DeviceKey("no y coordinate")),
            };
            Jwk::from_p256_public(&[&[form], x, y].concat())?
        }
        (Some(KTY_OKP), Some(CRV_ED25519)) => Jwk::from_ed25519_public(x)?,
        _ => return Err(MdocError::DeviceKey("neither a P-256 nor an Ed25519 key")),
    };
    // Both restrict what the key is used for, and the verifier holds a JWK to them.
    if let Some(alg) = get(KEY_ALG) {
        key = key.with_alg(algorithm(alg)?.as_str());
    }
    if let Some(operations) = get(KEY_OPS) {
        let verifies = operations.as_array().is_some_and(|operations| {
            operations
                .iter()
                .any(|operation| operation.as_integer() == Some(OP_VERIFY))
        });
        if !verifies {
            return Err(MdocError::DeviceKey("`key_ops` lacks verify"));
        }
    }
    Ok(key)
}
