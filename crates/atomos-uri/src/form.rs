// SPDX-License-Identifier: MIT OR Apache-2.0

//! The form encoding, `application/x-www-form-urlencoded` (the WHATWG URL
//! Standard, section 5.1): the fields of an HTML form's body and of a
//! request's query, each a name and a value, `&` between two, `=` between
//! a name and its value, both percent-encoded by [`percent`] and a `+` a
//! space -- in this encoding alone, never in a URI's own components.
//!
//! [`read`] reads them strictly, so that the fields it hands its caller are
//! the fields every server reads from the same bytes: an inspection that
//! reads a form otherwise than the application behind it is how an attack
//! passes it (the WAFFLED class; the web guard's study, section 4). What
//! two readers in use read differently is refused, each with the byte it
//! stands at ([`Error`]):
//! - a `%` not followed by two hexadecimal digits, which the WHATWG parser
//!   and PHP pass through as itself and others refuse; `%u` escapes are
//!   among them;
//! - a `;`, which Python's `parse_qsl` before 3.9.2 and Rack read as a
//!   separator, Go's `ParseQuery` refuses and drops with its field, and the
//!   WHATWG parser keeps in a value;
//! - a field without a name (`=x`), which the WHATWG parser and Go read as
//!   the name `""` and PHP drops;
//! - a zero byte, as written or escaped, at which a reader in C ends the
//!   text;
//! - a name or a value that does not decode to UTF-8, overlong forms
//!   among them, which a reader decodes in its own way or replaces.
//!
//! What every reader reads alike is read so: an empty element (`a=1&&b=2`,
//! a `&` first or last) names nothing and is passed over, a field without
//! `=` has the empty value, a value holds every `=` after the first, and a
//! name given twice is two fields, in their order, as forms send lists.
//! How many fields, and how long a name and a value may be once decoded,
//! are the caller's [`Limits`], each a refusal of its own past it.
//!
//! Said, not refused, as forms use it everywhere: PHP rewrites a `.`, a
//! space and a lone `[` of a name as `_` (its arrays' syntax), so that
//! `a.b` and `a b` reach a PHP application as `a_b`. A rule keyed on a
//! name, before an application in PHP, holds the rewritten name too.

use crate::percent;

/// How many fields a reading takes, and how long their names and values
/// may be: the caller's values, none taken for granted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The most fields, the empty elements not counted.
    pub fields: usize,
    /// The most bytes a name decodes to.
    pub name: usize,
    /// The most bytes a value decodes to.
    pub value: usize,
}

/// A field: its name and its value, decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    /// The name, never empty.
    pub name: String,
    /// The value, empty where none is given.
    pub value: String,
}

atomos_error::error! {
    /// Why a form is refused, named by the byte it fails at, the first byte 0.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// A `%` not followed by two hexadecimal digits.
        #[error("the `%` at byte {offset} is not followed by two hexadecimal digits")]
        Escape {
            /// Where the `%` stands.
            offset: usize,
        },
        /// A `;`, which some readers take for a separator.
        #[error("byte {offset} is a `;`, which some readers of forms take for a separator")]
        Semicolon {
            /// Where the `;` stands.
            offset: usize,
        },
        /// A field whose name is empty.
        #[error("the field at byte {offset} has no name")]
        Unnamed {
            /// Where the field begins.
            offset: usize,
        },
        /// A zero byte, as written or escaped.
        #[error("byte {offset} is a zero byte, as written or escaped")]
        Zero {
            /// Where the byte, or its `%`, stands.
            offset: usize,
        },
        /// A name or a value that does not decode to UTF-8.
        #[error("the name or value at byte {offset} does not decode to UTF-8")]
        Utf8 {
            /// Where the name or the value begins.
            offset: usize,
        },
        /// More fields than the limit.
        #[error("the form holds more than {most} fields")]
        Fields {
            /// The limit.
            most: usize,
        },
        /// A name that decodes to more bytes than the limit.
        #[error("the name at byte {offset} decodes to more than {most} bytes")]
        Name {
            /// Where the name begins.
            offset: usize,
            /// The limit.
            most: usize,
        },
        /// A value that decodes to more bytes than the limit.
        #[error("the value at byte {offset} decodes to more than {most} bytes")]
        Value {
            /// Where the value begins.
            offset: usize,
            /// The limit.
            most: usize,
        },
    }
}

/// The fields `input` holds, in their order.
///
/// # Errors
///
/// [`Error`] at the first field that is refused, or past a limit.
pub fn read(input: &[u8], limits: &Limits) -> Result<Vec<Field>, Error> {
    let mut fields = Vec::new();
    let mut offset = 0;
    for element in input.split(|&byte| byte == b'&') {
        let at = offset;
        offset += element.len() + 1;
        if element.is_empty() {
            continue;
        }
        if fields.len() == limits.fields {
            return Err(Error::Fields {
                most: limits.fields,
            });
        }
        fields.push(field(element, at, limits)?);
    }
    Ok(fields)
}

/// The field `element` holds, which begins at byte `at`.
fn field(element: &[u8], at: usize, limits: &Limits) -> Result<Field, Error> {
    if let Some(semicolon) = element.iter().position(|&byte| byte == b';') {
        return Err(Error::Semicolon {
            offset: at + semicolon,
        });
    }
    let (name, value, value_at) = match element.iter().position(|&byte| byte == b'=') {
        Some(equals) => (&element[..equals], &element[equals + 1..], at + equals + 1),
        None => (element, &b""[..], at + element.len()),
    };
    if name.is_empty() {
        return Err(Error::Unnamed { offset: at });
    }
    let (name_decoded, value_decoded) = match (decoded(name, at), decoded(value, value_at)) {
        (Ok(name), Ok(value)) => (name, value),
        // A zero byte before the malformed escape is the first fault; the
        // escapes before it are whole, each `%` one.
        (Err(offset), _) | (Ok(_), Err(offset)) => {
            return Err(
                zero(&element[..offset - at]).map_or(Error::Escape { offset }, |zero| {
                    Error::Zero { offset: at + zero }
                }),
            );
        }
    };
    if let Some(zero) = zero(element) {
        return Err(Error::Zero { offset: at + zero });
    }
    if name_decoded.len() > limits.name {
        return Err(Error::Name {
            offset: at,
            most: limits.name,
        });
    }
    if value_decoded.len() > limits.value {
        return Err(Error::Value {
            offset: value_at,
            most: limits.value,
        });
    }
    Ok(Field {
        name: String::from_utf8(name_decoded).map_err(|_| Error::Utf8 { offset: at })?,
        value: String::from_utf8(value_decoded).map_err(|_| Error::Utf8 { offset: value_at })?,
    })
}

/// The bytes `text`, which begins at byte `at`, decodes to: a `+` a space,
/// and every other byte as [`percent::read`] decodes it; else the byte the
/// malformed escape begins at.
fn decoded(text: &[u8], at: usize) -> Result<Vec<u8>, usize> {
    let mut decoded = Vec::with_capacity(text.len());
    let mut offset = at;
    for (index, run) in text.split(|&byte| byte == b'+').enumerate() {
        if index > 0 {
            decoded.push(b' ');
        }
        percent::read_into(run, &mut decoded).map_err(|error| offset + error.offset)?;
        offset += run.len() + 1;
    }
    Ok(decoded)
}

/// Where the first zero byte of `element`, as written or escaped as `%00`,
/// stands: read only once every escape of it decoded, so that each `%` is
/// one.
fn zero(element: &[u8]) -> Option<usize> {
    element.iter().enumerate().position(|(at, &byte)| {
        byte == 0 || (byte == b'%' && element.get(at + 1..at + 3) == Some(b"00"))
    })
}

#[cfg(test)]
mod tests {
    use super::{Error, Field, Limits, read};

    /// Room for every field the tests write.
    const ROOMY: Limits = Limits {
        fields: 16,
        name: 64,
        value: 64,
    };

    /// The fields `input` reads to, each as its name and value.
    fn pairs(input: &[u8]) -> Result<Vec<(String, String)>, Error> {
        read(input, &ROOMY).map(|fields| {
            fields
                .into_iter()
                .map(|Field { name, value }| (name, value))
                .collect()
        })
    }

    /// `pairs` as texts, for a comparison.
    fn owned(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    /// Verifies: REQ-FORMAT-271. Technique: partition, each form of an
    /// element. Oracle: specification, the WHATWG URL Standard's
    /// `application/x-www-form-urlencoded` parser.
    #[test]
    fn every_element_reads_as_the_url_standard_reads_it() {
        assert_eq!(pairs(b""), Ok(Vec::new()));
        assert_eq!(pairs(b"a=1&b=2"), Ok(owned(&[("a", "1"), ("b", "2")])));
        assert_eq!(pairs(b"a"), Ok(owned(&[("a", "")])));
        assert_eq!(pairs(b"a="), Ok(owned(&[("a", "")])));
        assert_eq!(pairs(b"a=b=c"), Ok(owned(&[("a", "b=c")])));
        assert_eq!(
            pairs(b"&a=1&&b=2&"),
            Ok(owned(&[("a", "1"), ("b", "2")])),
            "an empty element names nothing"
        );
        assert_eq!(
            pairs(b"a=1&a=2"),
            Ok(owned(&[("a", "1"), ("a", "2")])),
            "a name given twice is two fields"
        );
    }

    /// Verifies: REQ-FORMAT-271. Technique: partition, each class of
    /// escape and the plus. Oracle: specification, the WHATWG URL
    /// Standard's parser and RFC 3986 section 2.1.
    #[test]
    fn a_plus_is_a_space_and_an_escape_its_byte_in_names_and_values() {
        assert_eq!(
            pairs(b"first+name=Ada+Lovelace"),
            Ok(owned(&[("first name", "Ada Lovelace")]))
        );
        assert_eq!(
            pairs(b"q=1%2B1%3D2&%C3%A9t%c3%a9=%E2%82%AC"),
            Ok(owned(&[("q", "1+1=2"), ("\u{e9}t\u{e9}", "\u{20ac}")]))
        );
        assert_eq!(
            pairs(b"a=%2525"),
            Ok(owned(&[("a", "%25")])),
            "decoded once"
        );
        assert_eq!(pairs(b"a=++"), Ok(owned(&[("a", "  ")])));
        assert_eq!(pairs(b"a=%20+%20"), Ok(owned(&[("a", "   ")])));
    }

    /// Verifies: REQ-FORMAT-272. Technique: partition, each form two
    /// readers read differently. Oracle: specification, the readers the
    /// module names and their differences.
    #[test]
    fn what_two_readers_read_differently_is_refused_where_it_stands() {
        for (input, refusal) in [
            (&b"a=%"[..], Error::Escape { offset: 2 }),
            (b"a=1&b=%u0041", Error::Escape { offset: 6 }),
            (b"a=%4", Error::Escape { offset: 2 }),
            (b"%zz=1", Error::Escape { offset: 0 }),
            (b"a=1+%+", Error::Escape { offset: 4 }),
            (b"a=1;b=2", Error::Semicolon { offset: 3 }),
            (b"x=1&a;=2", Error::Semicolon { offset: 5 }),
            (b"x=1&=2", Error::Unnamed { offset: 4 }),
            (b"=", Error::Unnamed { offset: 0 }),
            (b"a=b%00c", Error::Zero { offset: 3 }),
            (b"a\0=1", Error::Zero { offset: 1 }),
            (b"a=%C3", Error::Utf8 { offset: 2 }),
            (b"x=1&a%C0%AF=1", Error::Utf8 { offset: 4 }),
            (b"a=\xff", Error::Utf8 { offset: 2 }),
            (b"a=%ED%A0%80", Error::Utf8 { offset: 2 }),
        ] {
            assert_eq!(pairs(input), Err(refusal), "{input:?}");
        }
    }

    /// Verifies: REQ-FORMAT-272. Technique: partition, a malformed escape
    /// beside a zero byte. Oracle: specification, a refusal names the
    /// first fault of its field.
    #[test]
    fn a_malformed_escape_and_a_zero_byte_are_named_in_their_order() {
        assert_eq!(pairs(b"a=%%00"), Err(Error::Escape { offset: 2 }));
        assert_eq!(pairs(b"a\0=%"), Err(Error::Zero { offset: 1 }));
        assert_eq!(pairs(b"a=%00%"), Err(Error::Zero { offset: 2 }));
        assert_eq!(pairs(b"%=\0"), Err(Error::Escape { offset: 0 }));
        assert_eq!(pairs(b"a=%2500"), Ok(owned(&[("a", "%00")])));
    }

    /// Verifies: REQ-FORMAT-273. Technique: boundary, each limit met and
    /// passed. Oracle: specification, the caller's limits.
    #[test]
    fn each_limit_is_taken_up_to_its_value_and_refused_past_it() {
        let limits = Limits {
            fields: 2,
            name: 3,
            value: 4,
        };
        assert_eq!(
            read(b"&&a=1&&b=2&&", &limits).map(|fields| fields.len()),
            Ok(2)
        );
        assert_eq!(
            read(b"a=1&b=2&c=3", &limits),
            Err(Error::Fields { most: 2 })
        );
        assert_eq!(read(b"a%41b=x", &limits).map(|fields| fields.len()), Ok(1));
        assert_eq!(
            read(b"x&abcd=1", &limits),
            Err(Error::Name { offset: 2, most: 3 })
        );
        assert_eq!(
            read(b"a=%41%42++", &limits).map(|fields| fields.len()),
            Ok(1)
        );
        assert_eq!(
            read(b"a=12345", &limits),
            Err(Error::Value { offset: 2, most: 4 })
        );
        let none = Limits {
            fields: 0,
            name: 0,
            value: 0,
        };
        assert_eq!(read(b"&&", &none), Ok(Vec::new()));
        assert_eq!(read(b"a", &none), Err(Error::Fields { most: 0 }));
    }

    /// Verifies: REQ-FORMAT-272. Technique: partition, each refusal said.
    /// Oracle: specification, the refusal's words.
    #[test]
    fn a_refusal_says_where_it_stands_and_why() {
        for (refusal, said) in [
            (
                Error::Escape { offset: 3 },
                "the `%` at byte 3 is not followed by two hexadecimal digits",
            ),
            (
                Error::Semicolon { offset: 1 },
                "byte 1 is a `;`, which some readers of forms take for a separator",
            ),
            (
                Error::Unnamed { offset: 0 },
                "the field at byte 0 has no name",
            ),
            (
                Error::Zero { offset: 2 },
                "byte 2 is a zero byte, as written or escaped",
            ),
            (
                Error::Utf8 { offset: 4 },
                "the name or value at byte 4 does not decode to UTF-8",
            ),
            (
                Error::Fields { most: 255 },
                "the form holds more than 255 fields",
            ),
            (
                Error::Name { offset: 0, most: 8 },
                "the name at byte 0 decodes to more than 8 bytes",
            ),
            (
                Error::Value { offset: 5, most: 9 },
                "the value at byte 5 decodes to more than 9 bytes",
            ),
        ] {
            assert_eq!(refusal.to_string(), said);
        }
    }
}
