// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `object::name` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); one constructor for a name's value, the escapes decoded
// only by reading, and the unchecked indexing replaced are atomos's own.

//! Names (ISO 32000-2 section 7.3.5).
//!
//! A name is a solidus followed by a run of regular characters (section
//! 7.2.3): `/Type`, `/A;Name_With-Various***Characters?`, `/1.2`; the
//! solidus is not part of its value, and `/` alone is the empty name. Any
//! byte other than NUL may be in its value by the escape `#` and two
//! hexadecimal digits, `#20` a space, `#23` the `#` itself. Names compare
//! by their values, byte for byte, so `/A#42` and `/AB` are the same name.
//!
//! A name without `#` borrows the file's bytes; one with escapes is copied
//! decoded. Before PDF 1.2 the `#` was a regular character with no special
//! meaning, so a `#` not followed by two hexadecimal digits stays itself
//! (`/A#4` is the value `A#4`), as hayro, pdf.js and `PDFium` read it; the
//! escape `#00`, which the clause forbids, decodes to NUL like any other.

use core::borrow::Borrow;
use core::fmt::{self, Debug, Display, Formatter};
use core::hash::{Hash, Hasher};
use core::ops::Deref;

use crate::filter::ascii_hex::decode_hex_digit;
use crate::reader::Reader;
use crate::trivia::is_regular_character;

/// A name, compared by its value.
#[derive(Clone)]
pub struct Name<'a>(Value<'a>);

impl<'a> Name<'a> {
    /// The name whose value is `value`, the bytes after the solidus with
    /// every escape decoded.
    #[must_use]
    pub fn new(value: &'a [u8]) -> Self {
        Self(Value::Borrowed(value))
    }

    /// The value, where it is UTF-8; otherwise the placeholder
    /// `{non-utf-8 name}`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(self.as_ref()).unwrap_or("{non-utf-8 name}")
    }

    /// The name at `r`, its escapes decoded.
    pub(crate) fn read(r: &mut Reader<'a>) -> Option<Self> {
        read_text(r).map(Self::decoded)
    }

    /// The name whose text, escapes included, is `text`.
    pub(crate) fn decoded(text: &'a [u8]) -> Self {
        if !text.contains(&b'#') {
            return Self::new(text);
        }
        let mut value = Vec::with_capacity(text.len());
        let mut r = Reader::new(text);
        while let Some(byte) = r.read_byte() {
            let escaped = match r.peek_bytes(2) {
                Some(&[high, low]) if byte == b'#' => {
                    decode_hex_digit(high).zip(decode_hex_digit(low))
                }
                _ => None,
            };
            match escaped {
                Some((high, low)) => {
                    r.skip_bytes(2);
                    value.push((high << 4) | low);
                }
                None => value.push(byte),
            }
        }
        Self(Value::Owned(value))
    }
}

impl Deref for Name<'_> {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_ref()
    }
}

impl AsRef<[u8]> for Name<'_> {
    fn as_ref(&self) -> &[u8] {
        match &self.0 {
            Value::Borrowed(value) => value,
            Value::Owned(value) => value,
        }
    }
}

impl Borrow<[u8]> for Name<'_> {
    fn borrow(&self) -> &[u8] {
        self.as_ref()
    }
}

impl PartialEq for Name<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.as_ref() == other.as_ref()
    }
}

impl Eq for Name<'_> {}

impl Hash for Name<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_ref().hash(state);
    }
}

impl PartialOrd for Name<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Name<'_> {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.as_ref().cmp(other.as_ref())
    }
}

/// The value as text where it is UTF-8, as bytes otherwise.
impl Debug for Name<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match core::str::from_utf8(self.as_ref()) {
            Ok(text) => Debug::fmt(text, f),
            Err(_) => Debug::fmt(self.as_ref(), f),
        }
    }
}

/// The name with its solidus, its value shown as by [`Name::as_str`].
impl Display for Name<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "/{}", self.as_str())
    }
}

/// The text of the name at `r`: the regular characters after its
/// solidus, escapes undecoded.
pub(crate) fn read_text<'a>(r: &mut Reader<'a>) -> Option<&'a [u8]> {
    r.forward_tag(b"/")?;
    r.span(|r| {
        r.forward_while(is_regular_character);
        Some(())
    })
}

#[derive(Clone)]
enum Value<'a> {
    Borrowed(&'a [u8]),
    Owned(Vec<u8>),
}
