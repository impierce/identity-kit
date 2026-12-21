//! JSON that refuses an object with the same member name twice.
//!
//! RFC 8259 §4 leaves the meaning of a repeated name open, and parsers disagree: the first one
//! wins in some, the last one in others. Two parties that read the same text differently can be
//! shown different contents, so the parsers of signed JSON objects here refuse the text.

use core::cell::Cell;
use core::fmt;
use std::collections::HashSet;

use serde::Deserialize;
use serde::de::{
    DeserializeSeed, Deserializer, Error as _, IgnoredAny, MapAccess, SeqAccess, Visitor,
};
use serde_json::{Map, Value};

use crate::cause::quoted;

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

/// Why [`check`] refused a text.
#[derive(Debug)]
pub(crate) enum CheckError {
    /// It is not one JSON value, or an object in it names a member twice.
    Json(serde_json::Error),
    /// The bounded member of the top-level object is an array of this many elements, more
    /// than the bound.
    TooMany(usize),
}

/// Checks that `json` is one JSON value whose objects, at every depth, name each member once,
/// without building it. With `bound`, the member of that name in the top-level object is
/// refused when it is an array of more elements than the number given: the elements beyond
/// the bound are counted and not looked into.
///
/// # Errors
///
/// A [`CheckError`].
pub(crate) fn check(json: &[u8], bound: Option<(&str, usize)>) -> Result<(), CheckError> {
    let count = Cell::new(0);
    let mut deserializer = serde_json::Deserializer::from_slice(json);
    let checked = deserializer
        .deserialize_any(UniqueVisitor {
            bound: bound.map(|(member, max)| Bound {
                member,
                max,
                count: &count,
            }),
        })
        .and_then(|Unique| deserializer.end());
    match (checked, bound) {
        (_, Some((_, max))) if count.get() > max => Err(CheckError::TooMany(count.get())),
        (Err(error), _) => Err(CheckError::Json(error)),
        (Ok(()), _) => Ok(()),
    }
}

/// The members of the object `json` is that `names` lists, and no others: a member this
/// function is not asked for is skipped without being built. `Value::Null` when `json` is not
/// an object.
///
/// The member `elements.0`, when it is an array, is read as its elements, each an object of
/// which the members `elements.1` are kept; an element that is no object is `Value::Null`, as
/// is the member when it is no array. The members `noted` are kept as `Value::Null`, whatever
/// their value: the caller learns that they are there.
///
/// The text has passed [`check`]; this function looks for no repeated names.
///
/// # Errors
///
/// The JSON error.
pub(crate) fn members(
    json: &[u8],
    names: &[&str],
    elements: (&str, &[&str]),
    noted: &[&str],
) -> Result<Value, serde_json::Error> {
    let mut deserializer = serde_json::Deserializer::from_slice(json);
    let value = Members {
        names,
        elements: Some(elements),
        noted,
    }
    .deserialize(&mut deserializer)?;
    deserializer.end()?;
    Ok(value)
}

/// The methods of a [`Visitor`] that every visitor here shares: what it expects, and
/// `$value` for every scalar, which has no members to read and nothing to repeat.
macro_rules! scalars {
    ($value:expr) => {
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a JSON value")
        }

        fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
            Ok($value)
        }

        fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
            Ok($value)
        }

        fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
            Ok($value)
        }

        fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
            Ok($value)
        }

        fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
            Ok($value)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok($value)
        }
    };
}

/// The object [`members`] reads.
#[derive(Clone, Copy)]
struct Members<'a> {
    names: &'a [&'a str],
    elements: Option<(&'a str, &'a [&'a str])>,
    noted: &'a [&'a str],
}

impl<'de> DeserializeSeed<'de> for Members<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Members<'_> {
    type Value = Value;

    scalars!(Value::Null);

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(Value::Null)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut object = Map::new();
        while let Some(name) = map.next_key::<String>()? {
            let value = match self.elements {
                Some((member, names)) if member == name => map.next_value_seed(Elements {
                    names,
                    noted: self.noted,
                })?,
                _ if self.names.contains(&name.as_str()) => map.next_value::<Value>()?,
                _ if self.noted.contains(&name.as_str()) => {
                    map.next_value::<IgnoredAny>()?;
                    Value::Null
                }
                _ => {
                    map.next_value::<IgnoredAny>()?;
                    continue;
                }
            };
            object.insert(name, value);
        }
        Ok(Value::Object(object))
    }
}

/// An array of objects of which [`Members`] keeps the named members.
struct Elements<'a> {
    names: &'a [&'a str],
    noted: &'a [&'a str],
}

impl<'de> DeserializeSeed<'de> for Elements<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Elements<'_> {
    type Value = Value;

    scalars!(Value::Null);

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut elements = Vec::new();
        while let Some(element) = seq.next_element_seed(Members {
            names: self.names,
            elements: None,
            noted: self.noted,
        })? {
            elements.push(element);
        }
        Ok(Value::Array(elements))
    }
}

/// The bound [`check`] holds a member of the top-level object to.
#[derive(Clone, Copy)]
struct Bound<'a> {
    member: &'a str,
    max: usize,
    count: &'a Cell<usize>,
}

impl<'de> DeserializeSeed<'de> for Bound<'_> {
    type Value = Unique;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Unique, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Bound<'_> {
    type Value = Unique;

    scalars!(Unique);

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Unique, A::Error> {
        UniqueVisitor { bound: None }.visit_map(map)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Unique, A::Error> {
        let mut count = 0_usize;
        while count < self.max && seq.next_element::<Unique>()?.is_some() {
            count += 1;
        }
        if count == self.max {
            // Whatever follows is counted for the error and not looked into.
            while seq.next_element::<IgnoredAny>()?.is_some() {
                count += 1;
                self.count.set(count);
            }
        }
        if count > self.max {
            return Err(A::Error::custom(format_args!(
                "`{}` has {count} elements, more than the {} accepted",
                self.member, self.max
            )));
        }
        Ok(Unique)
    }
}

/// A JSON value whose objects, at every depth, name each member once.
struct Unique;

impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(UniqueVisitor { bound: None })
    }
}

/// Visits a value for [`Unique`]; `bound` is the bound of [`check`] on the top-level object.
struct UniqueVisitor<'a> {
    bound: Option<Bound<'a>>,
}

impl<'de> Visitor<'de> for UniqueVisitor<'_> {
    type Value = Unique;

    scalars!(Unique);

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Unique, A::Error> {
        while seq.next_element::<Unique>()?.is_some() {}
        Ok(Unique)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Unique, A::Error> {
        let mut names = HashSet::new();
        while let Some(name) = map.next_key::<String>()? {
            match self.bound {
                Some(bound) if bound.member == name => map.next_value_seed(bound)?,
                _ => map.next_value::<Unique>()?,
            };
            if let Some(name) = names.replace(name) {
                return Err(A::Error::custom(format_args!(
                    "member {} appears twice",
                    quoted(&name)
                )));
            }
        }
        Ok(Unique)
    }
}

/// Whether `value` nests more than `limit` containers deep, descending no further than that:
/// a value built in memory may nest far deeper than any parser of this crate reads, and the
/// walk must not be what overflows the stack on it.
pub(crate) fn nests_deeper_than(value: &Value, limit: usize) -> bool {
    match value {
        Value::Array(items) => {
            limit == 0 || items.iter().any(|item| nests_deeper_than(item, limit - 1))
        }
        Value::Object(members) => {
            limit == 0
                || members
                    .values()
                    .any(|member| nests_deeper_than(member, limit - 1))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{CheckError, check, from_slice, members};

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

    #[test]
    fn the_bound_holds_the_named_member_only_and_to_more_elements_than_it() {
        let bound = Some(("signatures", 2));
        for text in [
            r#"{"signatures":[{},{}]}"#,
            r#"{"signatures":"none"}"#,
            // Another member, of as many elements as it likes.
            r#"{"other":[1,2,3],"signatures":[]}"#,
            r#"{"nested":{"signatures":[1,2,3]}}"#,
            "{}",
        ] {
            check(text.as_bytes(), bound).unwrap();
        }
        assert!(matches!(
            check(br#"{"signatures":[{},{},{},{}]}"#, bound),
            Err(CheckError::TooMany(4))
        ));
        // A bound of none: an absent or empty member is within it, one element is not.
        check(b"{}", Some(("signatures", 0))).unwrap();
        check(br#"{"signatures":[]}"#, Some(("signatures", 0))).unwrap();
        assert!(matches!(
            check(br#"{"signatures":[{}]}"#, Some(("signatures", 0))),
            Err(CheckError::TooMany(1))
        ));
    }

    #[test]
    fn members_keeps_what_it_is_asked_for() {
        let read = |text: &str| members(text.as_bytes(), &["a"], ("list", &["b"]), &["n"]);
        assert_eq!(
            read(r#"{"a":{"x":1},"n":[1,2],"skipped":{"y":2},"list":[{"b":1,"c":2},3]}"#).unwrap(),
            json!({"a": {"x": 1}, "n": null, "list": [{"b": 1}, null]})
        );
        // What is no object, or no array where the elements are, is `null`.
        assert_eq!(read("[1,{\"a\":2}]").unwrap(), json!(null));
        assert_eq!(read("7").unwrap(), json!(null));
        assert_eq!(read(r#"{"list":{"b":1}}"#).unwrap(), json!({"list": null}));
        assert!(read(r#"{"a":1} x"#).is_err());
    }
}
