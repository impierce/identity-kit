//! CBOR (RFC 8949): the part of it an mdoc and an OpenID4VP session transcript need.
//!
//! [`Value`] is one CBOR data item. Decoding is strict where leniency would let two readers see
//! two different credentials: a map key given twice is refused, as are trailing bytes and text
//! that is not UTF-8. Encodings a reader must understand, such as an indefinite length or an
//! integer longer than it need be, are accepted. Nesting is limited to [`Value::MAX_DEPTH`].
//!
//! Encoding uses the preferred serialization (RFC 8949 §4.1) with definite lengths, and keeps
//! the entries of a map in the order they are given.
//!
//! # Examples
//!
//! The `OpenID4VPHandover` structure of OpenID4VP 1.0 Appendix B.2.6.1 is an array of a text
//! string and a byte string:
//!
//! ```
//! use identity_kit::mdoc::cbor::Value;
//!
//! let handover = Value::from(vec![
//!     Value::from("OpenID4VPHandover"),
//!     Value::from(vec![0x01_u8, 0x02]),
//! ]);
//! let bytes = handover.to_vec();
//! assert_eq!(Value::from_slice(&bytes)?, handover);
//! # Ok::<(), identity_kit::mdoc::cbor::CborError>(())
//! ```

use std::collections::HashSet;

use serde_json::Value as Json;

use crate::jose::base64url;

/// The tag of a byte string that holds an encoded CBOR data item (RFC 8949 §3.4.5.1).
pub(super) const TAG_ENCODED_CBOR: u64 = 24;

/// A CBOR data item.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Value {
    /// An unsigned integer (major type 0).
    Unsigned(u64),
    /// A negative integer (major type 1): the value is `-1 - n`.
    Negative(u64),
    /// A byte string (major type 2).
    Bytes(Vec<u8>),
    /// A text string (major type 3).
    Text(String),
    /// An array (major type 4).
    Array(Vec<Value>),
    /// A map (major type 5), its entries in the order of the encoding.
    Map(Vec<(Value, Value)>),
    /// A tagged data item (major type 6).
    Tag(u64, Box<Value>),
    /// `false` or `true`.
    Bool(bool),
    /// `null`.
    Null,
    /// `undefined`.
    Undefined,
    /// Any other simple value.
    Simple(u8),
    /// A floating-point number, of half, single or double precision in the encoding.
    Float(f64),
}

/// CBOR that cannot be decoded, or not be expressed as JSON.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CborError {
    /// The input ends inside a data item.
    #[error("CBOR ends inside a data item")]
    UnexpectedEnd,
    /// Bytes follow the data item.
    #[error("{0} bytes follow the CBOR data item")]
    TrailingBytes(usize),
    /// The byte at this offset does not start a well-formed data item.
    #[error("CBOR is not well-formed at offset {0}")]
    NotWellFormed(usize),
    /// A text string is not UTF-8.
    #[error("a CBOR text string is not UTF-8")]
    InvalidUtf8,
    /// A map has the same key twice.
    #[error("a CBOR map has the same key twice")]
    DuplicateKey,
    /// Data items are nested deeper than [`Value::MAX_DEPTH`].
    #[error("CBOR is nested deeper than {} levels", Value::MAX_DEPTH)]
    TooDeep,
    /// A map has two keys that are the same JSON member name, or a key that is not one.
    #[error("a CBOR map has keys JSON cannot express")]
    JsonKey,
}

impl Value {
    /// How deep arrays, maps and tags may be nested.
    pub const MAX_DEPTH: usize = 32;

    /// Decodes `bytes`, which must hold exactly one data item.
    ///
    /// # Errors
    ///
    /// A [`CborError`] when `bytes` is not one well-formed data item within the limits of the
    /// [module documentation](self).
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CborError> {
        let mut decoder = Decoder { bytes, position: 0 };
        let value = decoder.value(0)?;
        match bytes.len() - decoder.position {
            0 => Ok(value),
            trailing => Err(CborError::TrailingBytes(trailing)),
        }
    }

    /// This data item, encoded.
    pub fn to_vec(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode(&mut out);
        out
    }

    /// The bytes `encoded` as an embedded data item: tag 24 around a byte string (RFC 8949
    /// §3.4.5.1), `#6.24(bstr .cbor T)` in CDDL.
    pub fn encoded_cbor(encoded: Vec<u8>) -> Self {
        Self::Tag(TAG_ENCODED_CBOR, Box::new(Self::Bytes(encoded)))
    }

    /// The bytes of the embedded data item, when this is one ([`encoded_cbor`](Self::encoded_cbor)).
    pub fn as_encoded_cbor(&self) -> Option<&[u8]> {
        match self {
            Self::Tag(TAG_ENCODED_CBOR, inner) => inner.as_bytes(),
            _ => None,
        }
    }

    /// The byte string, when this is one.
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }

    /// The text string, when this is one.
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            _ => None,
        }
    }

    /// The unsigned integer, when this is one.
    pub fn as_unsigned(&self) -> Option<u64> {
        match self {
            Self::Unsigned(number) => Some(*number),
            _ => None,
        }
    }

    /// The integer, when this is one that fits an `i64`.
    pub fn as_integer(&self) -> Option<i64> {
        match self {
            Self::Unsigned(number) => i64::try_from(*number).ok(),
            Self::Negative(number) => i64::try_from(*number).ok().map(|number| -1 - number),
            _ => None,
        }
    }

    /// The elements, when this is an array.
    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Self::Array(elements) => Some(elements),
            _ => None,
        }
    }

    /// The entries, when this is a map.
    pub fn as_map(&self) -> Option<&[(Value, Value)]> {
        match self {
            Self::Map(entries) => Some(entries),
            _ => None,
        }
    }

    /// The value of the text key `key`, when this is a map that has it.
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.as_map()?
            .iter()
            .find(|(name, _)| name.as_text() == Some(key))
            .map(|(_, value)| value)
    }

    /// This data item as JSON, by the advice of RFC 8949 §6.1: a byte string is its base64url
    /// encoding without padding, a tag is left out (so a date is its text), `undefined`, other
    /// simple values and numbers that are not finite are `null`, and an integer map key is its
    /// decimal text.
    ///
    /// # Errors
    ///
    /// [`CborError::JsonKey`] for a map key that is neither text nor an integer, and for two
    /// keys that are the same member name.
    pub fn to_json(&self) -> Result<Json, CborError> {
        Ok(match self {
            Self::Unsigned(number) => Json::from(*number),
            Self::Negative(_) => match self.as_integer() {
                Some(number) => Json::from(number),
                None => Json::from(self.negative_as_f64()),
            },
            Self::Bytes(bytes) => Json::from(base64url::encode(bytes)),
            Self::Text(text) => Json::from(text.as_str()),
            Self::Array(elements) => elements
                .iter()
                .map(Self::to_json)
                .collect::<Result<Vec<_>, _>>()?
                .into(),
            Self::Map(entries) => {
                let mut object = serde_json::Map::with_capacity(entries.len());
                for (key, value) in entries {
                    let name = match key {
                        Self::Text(name) => name.clone(),
                        _ => key.as_integer().ok_or(CborError::JsonKey)?.to_string(),
                    };
                    if object.insert(name, value.to_json()?).is_some() {
                        return Err(CborError::JsonKey);
                    }
                }
                Json::Object(object)
            }
            Self::Tag(_, inner) => inner.to_json()?,
            Self::Bool(value) => Json::from(*value),
            // `null` when it is not finite.
            Self::Float(number) => Json::from(*number),
            Self::Null | Self::Undefined | Self::Simple(_) => Json::Null,
        })
    }

    /// A negative integer below the range of `i64`, as the nearest number JSON has for it.
    #[expect(
        clippy::cast_precision_loss,
        reason = "JSON numbers of this size are doubles"
    )]
    fn negative_as_f64(&self) -> f64 {
        match self {
            Self::Negative(number) => -1.0 - *number as f64,
            _ => f64::NAN,
        }
    }

    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Unsigned(number) => head(out, 0, *number),
            Self::Negative(number) => head(out, 1, *number),
            Self::Bytes(bytes) => {
                head(out, 2, bytes.len() as u64);
                out.extend_from_slice(bytes);
            }
            Self::Text(text) => {
                head(out, 3, text.len() as u64);
                out.extend_from_slice(text.as_bytes());
            }
            Self::Array(elements) => {
                head(out, 4, elements.len() as u64);
                for element in elements {
                    element.encode(out);
                }
            }
            Self::Map(entries) => {
                head(out, 5, entries.len() as u64);
                for (key, value) in entries {
                    key.encode(out);
                    value.encode(out);
                }
            }
            Self::Tag(tag, inner) => {
                head(out, 6, *tag);
                inner.encode(out);
            }
            Self::Bool(false) => out.push(0xf4),
            Self::Bool(true) => out.push(0xf5),
            Self::Null => out.push(0xf6),
            Self::Undefined => out.push(0xf7),
            Self::Simple(value) => head(out, 7, u64::from(*value)),
            Self::Float(number) => encode_float(out, *number),
        }
    }
}

impl From<&str> for Value {
    fn from(text: &str) -> Self {
        Self::Text(text.to_owned())
    }
}

impl From<String> for Value {
    fn from(text: String) -> Self {
        Self::Text(text)
    }
}

impl From<bool> for Value {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

impl From<u64> for Value {
    fn from(number: u64) -> Self {
        Self::Unsigned(number)
    }
}

impl From<i64> for Value {
    fn from(number: i64) -> Self {
        match u64::try_from(number) {
            Ok(number) => Self::Unsigned(number),
            // `!n` is `-1 - n`, which is not negative here.
            Err(_) => Self::Negative((!number).unsigned_abs()),
        }
    }
}

impl From<Vec<u8>> for Value {
    fn from(bytes: Vec<u8>) -> Self {
        Self::Bytes(bytes)
    }
}

impl From<Vec<Value>> for Value {
    fn from(elements: Vec<Value>) -> Self {
        Self::Array(elements)
    }
}

/// The initial byte of a data item and its argument, in the shortest form (RFC 8949 §4.1).
#[expect(
    clippy::cast_possible_truncation,
    reason = "each arm holds an argument that fits"
)]
fn head(out: &mut Vec<u8>, major: u8, argument: u64) {
    let major = major << 5;
    match argument {
        0..24 => out.push(major | argument as u8),
        24..0x100 => out.extend([major | 0x18, argument as u8]),
        0x100..0x1_0000 => {
            out.push(major | 0x19);
            out.extend((argument as u16).to_be_bytes());
        }
        0x1_0000..0x1_0000_0000 => {
            out.push(major | 0x1a);
            out.extend((argument as u32).to_be_bytes());
        }
        _ => {
            out.push(major | 0x1b);
            out.extend(argument.to_be_bytes());
        }
    }
}

/// `number` in the shortest precision that holds it.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a narrower precision is used only when it holds the same number"
)]
fn encode_float(out: &mut Vec<u8>, number: f64) {
    if number.is_nan() {
        out.extend([0xf9, 0x7e, 0x00]);
        return;
    }
    let single = number as f32;
    if f64::from(single).to_bits() != number.to_bits() {
        out.push(0xfb);
        out.extend(number.to_be_bytes());
    } else if let Some(half) = half_from_single(single) {
        out.push(0xf9);
        out.extend(half.to_be_bytes());
    } else {
        out.push(0xfa);
        out.extend(single.to_be_bytes());
    }
}

/// The half-precision encoding of `number`, when there is an exact one.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the shifts leave 16 bits, and the result is compared with the number"
)]
fn half_from_single(number: f32) -> Option<u16> {
    let bits = number.to_bits();
    let sign = (bits >> 16) as u16 & 0x8000;
    let exponent = (bits >> 23) & 0xff;
    let mantissa = bits & 0x007f_ffff;
    let magnitude = match exponent {
        0xff => 0x7c00,
        113..=142 => (((exponent - 112) << 10) | (mantissa >> 13)) as u16,
        // Subnormal as a half: the implicit bit becomes explicit.
        103..=112 => ((mantissa | 0x0080_0000) >> (126 - exponent)) as u16,
        _ => 0,
    };
    let half = sign | magnitude;
    (half_to_double(half).to_bits() == f64::from(number).to_bits()).then_some(half)
}

/// The number a half-precision encoding stands for (RFC 8949 Appendix D).
fn half_to_double(half: u16) -> f64 {
    let exponent = i32::from((half >> 10) & 0x1f);
    let mantissa = f64::from(half & 0x3ff);
    let magnitude = match exponent {
        0 => mantissa * 2f64.powi(-24),
        31 if mantissa == 0.0 => f64::INFINITY,
        31 => f64::NAN,
        _ => (mantissa + 1024.0) * 2f64.powi(exponent - 25),
    };
    if half & 0x8000 == 0 {
        magnitude
    } else {
        -magnitude
    }
}

/// The argument of an initial byte: a number, or the mark of an indefinite length.
#[derive(Clone, Copy)]
enum Argument {
    Number(u64),
    Indefinite,
}

/// The stop code of an indefinite length (RFC 8949 §3.2.1).
const BREAK: u8 = 0xff;

struct Decoder<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Decoder<'a> {
    fn take(&mut self, length: u64) -> Result<&'a [u8], CborError> {
        let taken = usize::try_from(length)
            .ok()
            .and_then(|length| self.bytes[self.position..].get(..length))
            .ok_or(CborError::UnexpectedEnd)?;
        self.position += taken.len();
        Ok(taken)
    }

    /// The next `length` bytes (at most 8) as a big-endian number.
    fn number(&mut self, length: u64) -> Result<u64, CborError> {
        Ok(self
            .take(length)?
            .iter()
            .fold(0, |number, byte| (number << 8) | u64::from(*byte)))
    }

    /// Whether the next byte is the stop code, which is consumed if so.
    fn at_break(&mut self) -> bool {
        let found = self.bytes.get(self.position) == Some(&BREAK);
        self.position += usize::from(found);
        found
    }

    /// Whether another element follows, of a container `read` elements of which were read.
    fn more(&mut self, length: Argument, read: u64) -> bool {
        match length {
            Argument::Number(length) => read < length,
            Argument::Indefinite => !self.at_break(),
        }
    }

    fn head(&mut self) -> Result<(u8, u8, Argument), CborError> {
        let start = self.position;
        let initial = self.take(1)?[0];
        let (major, information) = (initial >> 5, initial & 0x1f);
        let argument = match information {
            0..24 => Argument::Number(u64::from(information)),
            24..28 => Argument::Number(self.number(1 << (information - 24))?),
            31 if matches!(major, 2..=5) => Argument::Indefinite,
            _ => return Err(CborError::NotWellFormed(start)),
        };
        Ok((major, information, argument))
    }

    fn value(&mut self, depth: usize) -> Result<Value, CborError> {
        if depth > Value::MAX_DEPTH {
            return Err(CborError::TooDeep);
        }
        let start = self.position;
        let (major, information, argument) = self.head()?;
        match (major, argument) {
            (0, Argument::Number(number)) => Ok(Value::Unsigned(number)),
            (1, Argument::Number(number)) => Ok(Value::Negative(number)),
            (2, _) => self.string(major, argument).map(Value::Bytes),
            (3, Argument::Number(length)) => self.take(length).and_then(text).map(Value::Text),
            (3, Argument::Indefinite) => {
                // Each chunk is UTF-8 by itself (RFC 8949 §3.2.3).
                let mut whole = String::new();
                while !self.at_break() {
                    whole.push_str(&text(self.chunk(major)?)?);
                }
                Ok(Value::Text(whole))
            }
            (4, length) => {
                let mut elements = Vec::new();
                while self.more(length, elements.len() as u64) {
                    elements.push(self.value(depth + 1)?);
                }
                Ok(Value::Array(elements))
            }
            (5, length) => {
                let mut entries = Vec::new();
                let mut keys = HashSet::new();
                while self.more(length, entries.len() as u64) {
                    let key = self.value(depth + 1)?;
                    // Compared by their encoding, so that a key written in two ways is one key.
                    if !keys.insert(key.to_vec()) {
                        return Err(CborError::DuplicateKey);
                    }
                    entries.push((key, self.value(depth + 1)?));
                }
                Ok(Value::Map(entries))
            }
            (6, Argument::Number(tag)) => Ok(Value::Tag(tag, Box::new(self.value(depth + 1)?))),
            (7, Argument::Number(argument)) => simple(information, argument, start),
            _ => Err(CborError::NotWellFormed(start)),
        }
    }

    /// The content of a byte string.
    fn string(&mut self, major: u8, length: Argument) -> Result<Vec<u8>, CborError> {
        match length {
            Argument::Number(length) => self.take(length).map(<[u8]>::to_vec),
            Argument::Indefinite => {
                let mut whole = Vec::new();
                while !self.at_break() {
                    whole.extend_from_slice(self.chunk(major)?);
                }
                Ok(whole)
            }
        }
    }

    /// One chunk of an indefinite-length string: a definite-length string of its major type.
    fn chunk(&mut self, major: u8) -> Result<&'a [u8], CborError> {
        let start = self.position;
        match self.head()? {
            (found, _, Argument::Number(length)) if found == major => self.take(length),
            _ => Err(CborError::NotWellFormed(start)),
        }
    }
}

fn text(bytes: &[u8]) -> Result<String, CborError> {
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| CborError::InvalidUtf8)
}

/// A data item of major type 7: a simple value or a floating-point number.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the argument was read from as many bytes as it is cast to"
)]
fn simple(information: u8, argument: u64, start: usize) -> Result<Value, CborError> {
    Ok(match (information, argument) {
        (25, bits) => Value::Float(half_to_double(bits as u16)),
        (26, bits) => Value::Float(f64::from(f32::from_bits(bits as u32))),
        (27, bits) => Value::Float(f64::from_bits(bits)),
        // The two-byte form is for values from 32 on (RFC 8949 §3.3).
        (24, 0..32) => return Err(CborError::NotWellFormed(start)),
        (_, 20) => Value::Bool(false),
        (_, 21) => Value::Bool(true),
        (_, 22) => Value::Null,
        (_, 23) => Value::Undefined,
        (_, value) => Value::Simple(value as u8),
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    /// RFC 8949 Appendix A: the examples in the preferred serialization decode to their value
    /// and encode back to the same bytes.
    #[test]
    fn rfc8949_appendix_a_round_trips() {
        let array = |numbers: &[u64]| Value::Array(numbers.iter().map(|n| (*n).into()).collect());
        for (encoded, value) in [
            ("00", Value::Unsigned(0)),
            ("17", Value::Unsigned(23)),
            ("1818", Value::Unsigned(24)),
            ("1903e8", Value::Unsigned(1000)),
            ("1a000f4240", Value::Unsigned(1_000_000)),
            ("1b000000e8d4a51000", Value::Unsigned(1_000_000_000_000)),
            ("1bffffffffffffffff", Value::Unsigned(u64::MAX)),
            ("3bffffffffffffffff", Value::Negative(u64::MAX)),
            ("20", Value::from(-1_i64)),
            ("3863", Value::from(-100_i64)),
            ("3903e7", Value::from(-1000_i64)),
            ("f90000", Value::Float(0.0)),
            ("f98000", Value::Float(-0.0)),
            ("f93c00", Value::Float(1.0)),
            ("fb3ff199999999999a", Value::Float(1.1)),
            ("f93e00", Value::Float(1.5)),
            ("f97bff", Value::Float(65504.0)),
            ("fa47c35000", Value::Float(100_000.0)),
            ("fa7f7fffff", Value::Float(3.402_823_466_385_288_6e38)),
            ("fb7e37e43c8800759c", Value::Float(1.0e300)),
            ("f90001", Value::Float(5.960_464_477_539_063e-8)),
            ("f90400", Value::Float(0.000_061_035_156_25)),
            ("f9c400", Value::Float(-4.0)),
            ("fbc010666666666666", Value::Float(-4.1)),
            ("f97c00", Value::Float(f64::INFINITY)),
            ("f9fc00", Value::Float(f64::NEG_INFINITY)),
            ("f4", Value::Bool(false)),
            ("f5", Value::Bool(true)),
            ("f6", Value::Null),
            ("f7", Value::Undefined),
            ("f0", Value::Simple(16)),
            ("f8ff", Value::Simple(255)),
            (
                "c074323031332d30332d32315432303a30343a30305a",
                Value::Tag(0, Box::new("2013-03-21T20:04:00Z".into())),
            ),
            (
                "d818456449455446",
                Value::encoded_cbor(b"\x64IETF".to_vec()),
            ),
            ("40", Value::Bytes(vec![])),
            ("4401020304", Value::Bytes(vec![1, 2, 3, 4])),
            ("60", Value::from("")),
            ("62225c", Value::from("\"\\")),
            ("64f0908591", Value::from("\u{10151}")),
            ("80", array(&[])),
            ("83010203", array(&[1, 2, 3])),
            (
                "8301820203820405",
                Value::Array(vec![1_u64.into(), array(&[2, 3]), array(&[4, 5])]),
            ),
            ("a0", Value::Map(vec![])),
            (
                "a26161016162820203",
                Value::Map(vec![
                    ("a".into(), 1_u64.into()),
                    ("b".into(), array(&[2, 3])),
                ]),
            ),
        ] {
            let encoded = hex(encoded);
            assert_eq!(Value::from_slice(&encoded).as_ref(), Ok(&value));
            assert_eq!(value.to_vec(), encoded, "{value:?}");
        }
        assert_eq!(
            Value::from_slice(&hex("f97e00")).unwrap().to_vec(),
            hex("f97e00")
        );
    }

    /// RFC 8949 Appendix A, the examples of indefinite length, and §3.2.2.
    #[test]
    fn indefinite_lengths_are_read() {
        for (indefinite, definite) in [
            ("5f42010243030405ff", "450102030405"),
            ("7f657374726561646d696e67ff", "6973747265616d696e67"),
            ("9fff", "80"),
            ("9f018202039f0405ffff", "8301820203820405"),
            ("bf61610161629f0203ffff", "a26161016162820203"),
        ] {
            let value = Value::from_slice(&hex(indefinite)).unwrap();
            assert_eq!(value.to_vec(), hex(definite));
        }
        // An integer in more bytes than it needs.
        assert_eq!(Value::from_slice(&hex("1800")), Ok(Value::Unsigned(0)));
    }

    /// RFC 8949 Appendix F: examples of data that is not well-formed.
    #[test]
    fn not_well_formed_is_refused() {
        for encoded in [
            "",
            "18",
            "19",
            "1a",
            "1b",
            "1901",
            "1a0102",
            "38",
            "58",
            "78",
            "98",
            "9a01ff00",
            "b8",
            "d8",
            "f8",
            "f900",
            "fa0000",
            "41",
            "61",
            "5affffffff00",
            "5bffffffffffffffff010203",
            "7affffffff00",
            "81",
            "818181818181818181",
            "8200",
            "a1",
            "a20102",
            "a100",
            "a2000000",
            "c0",
            "5f4100",
            "7f6100",
            "9f",
            "9f0102",
            "bf",
            "bf01020102",
            "819f",
            "9f8000",
            "1c",
            "1d",
            "1e",
            "3c",
            "5c",
            "7c",
            "9c",
            "bc",
            "dc",
            "fc",
            "fd",
            "fe",
            "f800",
            "f818",
            "f81f",
            "5f00ff",
            "5f6100ff",
            "5f80ff",
            "5fa0ff",
            "5fc000ff",
            "5fe0ff",
            "7f4100ff",
            "5f5f4100ffff",
            "7f7f6100ffff",
            "ff",
            "81ff",
            "8200ff",
            "a1ff",
            "a1ff00",
            "a100ff",
            "9fff81ff",
            "bf00ff",
            "bf000000ff",
            "1f",
            "3f",
            "df",
        ] {
            assert!(Value::from_slice(&hex(encoded)).is_err(), "{encoded}");
        }
        assert_eq!(
            Value::from_slice(&hex("0000")),
            Err(CborError::TrailingBytes(1))
        );
        assert_eq!(Value::from_slice(&hex("61ff")), Err(CborError::InvalidUtf8));
        // A character split over two chunks.
        assert_eq!(
            Value::from_slice(&hex("7f61c361bcff")),
            Err(CborError::InvalidUtf8)
        );
    }

    #[test]
    fn a_map_key_given_twice_is_refused() {
        for encoded in ["a2616101616102", "a200011800 02", "bf616101616102ff"] {
            assert_eq!(
                Value::from_slice(&hex(&encoded.replace(' ', ""))),
                Err(CborError::DuplicateKey),
                "{encoded}"
            );
        }
        // An integer and its text are two keys.
        assert!(Value::from_slice(&hex("a20101613102")).is_ok());
    }

    #[test]
    fn nesting_is_limited() {
        let nested = |depth| [vec![0x81; depth], vec![0x00]].concat();
        assert!(Value::from_slice(&nested(Value::MAX_DEPTH)).is_ok());
        assert_eq!(
            Value::from_slice(&nested(Value::MAX_DEPTH + 1)),
            Err(CborError::TooDeep)
        );
        assert_eq!(
            Value::from_slice(&[0xc1].repeat(100_000)),
            Err(CborError::TooDeep)
        );
    }

    #[test]
    fn json_follows_rfc8949_6_1() {
        let value = Value::Map(vec![
            ("portrait".into(), Value::Bytes(vec![0xff, 0xd8])),
            (
                "birth_date".into(),
                Value::Tag(1004, Box::new("1990-01-31".into())),
            ),
            ("age".into(), Value::from(34_u64)),
            ("offset".into(), Value::from(-1_i64)),
            ("weight".into(), Value::Float(70.5)),
            ("nothing".into(), Value::Undefined),
            ("nan".into(), Value::Float(f64::NAN)),
            (1_u64.into(), Value::Array(vec![true.into()])),
        ]);
        assert_eq!(
            value.to_json().unwrap(),
            json!({
                "portrait": "_9g",
                "birth_date": "1990-01-31",
                "age": 34,
                "offset": -1,
                "weight": 70.5,
                "nothing": null,
                "nan": null,
                "1": [true],
            })
        );
        for keys in [
            vec![Value::from(1_u64), Value::from("1")],
            vec![Value::Null],
            vec![Value::Bytes(vec![1])],
        ] {
            let map = Value::Map(keys.into_iter().map(|key| (key, Value::Null)).collect());
            assert_eq!(map.to_json(), Err(CborError::JsonKey));
        }
    }

    #[test]
    fn integers() {
        for number in [0, 1, -1, i64::MAX, i64::MIN] {
            assert_eq!(Value::from(number).as_integer(), Some(number));
        }
        assert_eq!(Value::Unsigned(u64::MAX).as_integer(), None);
        assert_eq!(Value::Negative(u64::MAX).as_integer(), None);
    }
}
