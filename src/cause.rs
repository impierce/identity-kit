//! The source of an error, shown after its message.

use core::fmt;

/// `": {source}"` when there is a source, nothing otherwise: for an error whose message names
/// what went wrong and whose source, when it has one, says why.
pub(crate) struct Cause<'a, T: ?Sized>(Option<&'a T>);

impl<T: fmt::Display + ?Sized> fmt::Display for Cause<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(source) => write!(f, ": {source}"),
            None => Ok(()),
        }
    }
}

/// The [`Cause`] of `source`.
pub(crate) fn cause<T: ?Sized>(source: Option<&T>) -> Cause<'_, T> {
    Cause(source)
}

/// Text a token carries, for an error message: quoted and escaped as `{:?}` writes a string, so
/// that a line break or a control character in it cannot pass for part of the message or of a
/// log, and cut after [`Quoted::MAX`] characters.
pub(crate) struct Quoted<'a>(&'a str);

impl Quoted<'_> {
    /// The most characters of the text that are shown.
    const MAX: usize = 64;
}

impl fmt::Display for Quoted<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0.char_indices().nth(Self::MAX) {
            Some((end, _)) => write!(f, "{:?}…", &self.0[..end]),
            None => write!(f, "{:?}", self.0),
        }
    }
}

/// `text`, [`Quoted`].
pub(crate) fn quoted(text: &str) -> Quoted<'_> {
    Quoted(text)
}

#[cfg(test)]
mod tests {
    use super::quoted;

    #[test]
    fn token_text_is_escaped_and_cut() {
        assert_eq!(quoted("ES256").to_string(), r#""ES256""#);
        assert_eq!(quoted("a\nb\u{1b}`").to_string(), r#""a\nb\u{1b}`""#);
        let long = "é".repeat(65);
        assert_eq!(quoted(&long).to_string(), format!("{:?}…", "é".repeat(64)));
        assert_eq!(
            quoted(&"é".repeat(64)).to_string(),
            format!("{:?}", "é".repeat(64))
        );
    }
}
