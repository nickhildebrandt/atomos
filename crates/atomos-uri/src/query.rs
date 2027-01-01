// SPDX-License-Identifier: MIT OR Apache-2.0

//! A query of names and values (RFC 3986 section 3.4 as HTML's forms and
//! every web service write one): pairs apart by `&`, each a name and,
//! after an `=`, a value, both percent-encoded.
//!
//! Read, every name and value is decoded and must be UTF-8; a `+` is a `+`,
//! as RFC 3986 reads it, never a space, which only HTML's form encoding
//! makes of it and which `SigV4` and every writer here write `%20`.
//! Written, every byte of a name or value but the unreserved characters
//! (section 2.3) is escaped ([`percent::UNRESERVED`]), so that no `&`,
//! `=`, `+`, `#` or space a value holds is read as the query's own, and
//! the text is the one `SigV4`'s canonical query takes.

use std::fmt;

use crate::error::{Component, Error, Fault};
use crate::{grammar, percent};

/// A query's pairs, decoded, in the order they came.
///
/// ```
/// use atomos_uri::Query;
///
/// let mut query = Query::default();
/// query.push("hostname", "home.example.org");
/// query.push("note", "a&b=c d+e");
/// assert_eq!(query.to_string(), "hostname=home.example.org&note=a%26b%3Dc%20d%2Be");
/// let read = Query::read(&query.to_string())?;
/// assert_eq!(read, query);
/// assert_eq!(read.values("note").collect::<Vec<_>>(), ["a&b=c d+e"]);
/// # Ok::<(), atomos_uri::Error>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Query {
    pairs: Vec<(String, String)>,
}

impl Query {
    /// The query `text` writes, after its `?`. An empty pair -- `a&&b`, a
    /// trailing `&` -- names nothing and is passed over; a pair without an
    /// `=` has the empty value.
    ///
    /// # Errors
    ///
    /// [`Error`] at a byte a query does not take, a `%` not followed by
    /// two hexadecimal digits, or the first byte of a name or value that
    /// decodes to no UTF-8 ([`Fault::QueryText`]).
    pub fn read(text: &str) -> Result<Self, Error> {
        grammar::checked(text, 0, Component::Query, grammar::query_byte)?;
        let mut pairs = Vec::new();
        let mut at = 0;
        for pair in text.split('&') {
            if !pair.is_empty() {
                let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
                let value_at = at + name.len() + 1;
                pairs.push((decoded(name, at)?, decoded(value, value_at)?));
            }
            at += pair.len() + 1;
        }
        Ok(Self { pairs })
    }

    /// `name` given `value`, after the pairs given before.
    pub fn push(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.pairs.push((name.into(), value.into()));
    }

    /// The pairs, in the order they came.
    pub fn pairs(&self) -> impl Iterator<Item = (&str, &str)> {
        self.pairs
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
    }

    /// The values given for `name`, in the order they came.
    pub fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.pairs()
            .filter(move |(given, _)| *given == name)
            .map(|(_, value)| value)
    }

    /// Whether `name` is given at all.
    #[must_use]
    pub fn has(&self, name: &str) -> bool {
        self.values(name).next().is_some()
    }

    /// Whether it gives nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pairs.is_empty()
    }
}

impl fmt::Display for Query {
    /// Its pairs as `name=value`, apart by `&`, every byte of each but the
    /// unreserved characters escaped.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (at, (name, value)) in self.pairs.iter().enumerate() {
            if at > 0 {
                formatter.write_str("&")?;
            }
            let name = percent::write(name.as_bytes(), percent::UNRESERVED);
            let value = percent::write(value.as_bytes(), percent::UNRESERVED);
            write!(formatter, "{name}={value}")?;
        }
        Ok(())
    }
}

/// The text `text`, which stands at `at` and was checked by the grammar,
/// decodes to.
fn decoded(text: &str, at: usize) -> Result<String, Error> {
    percent::read(text.as_bytes())
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .ok_or(Error::new(Fault::QueryText, at))
}

#[cfg(test)]
mod tests {
    use super::Query;
    use crate::error::{Component, Error, Fault};

    /// Verifies: REQ-FORMAT-281. Technique: partition, empty pairs, a pair
    /// without `=`, a repeated name, escapes and a `+`. Oracle:
    /// specification, RFC 3986 section 3.4 and `SigV4`'s query.
    #[test]
    fn a_query_is_read_into_its_pairs_in_order() {
        let read = Query::read("a=1&&b&a=%32+&c=x=y&").expect("it reads");
        assert_eq!(
            read.pairs().collect::<Vec<_>>(),
            [("a", "1"), ("b", ""), ("a", "2+"), ("c", "x=y")]
        );
        assert_eq!(read.values("a").collect::<Vec<_>>(), ["1", "2+"]);
        assert!(read.has("b") && !read.has("d"));
        assert!(!read.is_empty());
        assert!(Query::read("").expect("it reads").is_empty());
        assert!(Query::read("&&").expect("it reads").is_empty());
    }

    /// Verifies: REQ-FORMAT-281. Technique: error guessing, a byte outside
    /// the grammar, a malformed escape, and a name and a value that decode
    /// to no UTF-8. Oracle: specification, RFC 3986 section 3.4.
    #[test]
    fn a_query_that_does_not_decode_is_refused_at_its_byte() {
        for (text, fault, offset) in [
            (
                "a=b c",
                Fault::Byte {
                    component: Component::Query,
                    byte: b' ',
                },
                3,
            ),
            ("a=%4", Fault::Escape(Component::Query), 2),
            ("a=1&%FF=2", Fault::QueryText, 4),
            ("a=1&b=%C3", Fault::QueryText, 6),
        ] {
            assert_eq!(Query::read(text), Err(Error { fault, offset }), "{text:?}");
        }
        assert_eq!(
            Fault::QueryText.to_string(),
            "the query holds a name or a value that decodes to no UTF-8"
        );
    }

    /// Verifies: REQ-FORMAT-281. Technique: partition, every byte class a
    /// value may hold that a query reads as its own. Oracle: specification,
    /// RFC 3986 sections 2.3 and 3.4.
    #[test]
    fn a_query_is_written_with_every_reserved_byte_escaped() {
        let mut query = Query::default();
        assert_eq!(query.to_string(), "");
        query.push("myip", "192.0.2.1");
        query.push("q", "a b&c=d+e#f/g?h~i");
        query.push("\u{e9}", "");
        assert_eq!(
            query.to_string(),
            "myip=192.0.2.1&q=a%20b%26c%3Dd%2Be%23f%2Fg%3Fh~i&%C3%A9="
        );
        assert_eq!(Query::read(&query.to_string()), Ok(query));
    }
}
