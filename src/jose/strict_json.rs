//! JSON that refuses an object with the same member name twice.
//!
//! RFC 8259 §4 leaves the meaning of a repeated name open, and parsers disagree: the first one
//! wins in some, the last one in others. Two parties that read the same text differently can be
//! shown different contents, so the parsers of signed JSON objects here refuse the text.

use core::fmt;
use std::collections::HashSet;

use serde::Deserialize;
use serde::de::{Deserializer, Error as _, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

/// Parses `json` as one JSON value, with nothing but whitespace after it.
///
/// # Errors
///
/// The JSON error, or one that names the member an object at any depth has twice.
pub(crate) fn from_slice(json: &[u8]) -> Result<Value, serde_json::Error> {
    // Two passes: one that only looks for repeated names, and the ordinary one. A visitor
    // that built the `Value` itself would have to repeat how `serde_json` represents numbers,
    // which depends on its Cargo features.
    let mut deserializer = serde_json::Deserializer::from_slice(json);
    Unique::deserialize(&mut deserializer)?;
    deserializer.end()?;
    serde_json::from_slice(json)
}

/// A JSON value whose objects, at every depth, name each member once.
struct Unique;

impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(UniqueVisitor)
    }
}

struct UniqueVisitor;

impl<'de> Visitor<'de> for UniqueVisitor {
    type Value = Unique;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<Unique, E> {
        Ok(Unique)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Unique, E> {
        Ok(Unique)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Unique, E> {
        Ok(Unique)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Unique, E> {
        Ok(Unique)
    }

    fn visit_str<E>(self, _: &str) -> Result<Unique, E> {
        Ok(Unique)
    }

    fn visit_unit<E>(self) -> Result<Unique, E> {
        Ok(Unique)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Unique, A::Error> {
        while seq.next_element::<Unique>()?.is_some() {}
        Ok(Unique)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Unique, A::Error> {
        let mut names = HashSet::new();
        while let Some(name) = map.next_key::<String>()? {
            map.next_value::<Unique>()?;
            if let Some(name) = names.replace(name) {
                return Err(A::Error::custom(format_args!(
                    "member `{name}` appears twice"
                )));
            }
        }
        Ok(Unique)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::from_slice;

    #[test]
    fn values_parse_as_serde_json_parses_them() {
        let text =
            br#" {"a": [1, -2, 3.5, "x", null, true, {"b": {}}], "c": 18446744073709551615} "#;
        assert_eq!(
            from_slice(text).unwrap(),
            json!({ "a": [1, -2, 3.5, "x", null, true, { "b": {} }], "c": u64::MAX })
        );
    }

    #[test]
    fn repeated_names_are_refused_at_any_depth() {
        for text in [
            r#"{"a":1,"a":2}"#,
            r#"{"a":1,"a":1}"#,
            r#"{"a":{"b":1,"b":2}}"#,
            r#"[{"a":1},{"b":[{"c":1,"c":2}]}]"#,
            // The same name, escaped differently.
            r#"{"a":1,"\u0061":2}"#,
        ] {
            let error = from_slice(text.as_bytes()).unwrap_err();
            assert!(
                error.to_string().contains("appears twice"),
                "{text}: {error}"
            );
        }
        // The same name in two objects is not a repetition.
        from_slice(br#"[{"a":1},{"a":2}]"#).unwrap();
        from_slice(br#"{"a":{"a":1}}"#).unwrap();
    }

    #[test]
    fn trailing_text_and_malformed_json_are_refused() {
        for text in ["{} {}", "{}x", "{", "", "{\"a\":}"] {
            assert!(from_slice(text.as_bytes()).is_err(), "{text}");
        }
    }
}
