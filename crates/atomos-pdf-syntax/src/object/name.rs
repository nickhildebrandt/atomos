// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `object::name` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); one constructor for a name's value, the escapes decoded
// only by reading, their bytes held of the document's budget, and the
// unchecked indexing replaced are atomos's own.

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
//! decoded, its bytes -- no more than its text's -- reserved of the
//! document's budget first (REQ-PDF-5), with the record that shares them
//! among the name's clones;
//! where the budget refuses them the name is not read, said as
//! [`Code::BudgetExhausted`](crate::diagnostic::Code::BudgetExhausted).
//! Before PDF 1.2 the `#` was a regular character with no special
//! meaning, so a `#` not followed by two hexadecimal digits stays itself
//! (`/A#4` is the value `A#4`), as hayro, pdf.js and `PDFium` read it; the
//! escape `#00`, which the clause forbids, decodes to NUL like any other.

use core::borrow::Borrow;
use core::fmt::{self, Debug, Display, Formatter};
use core::hash::{Hash, Hasher};
use core::ops::Deref;
use std::sync::Arc;

use atomos_budget::{Budget, Exhausted, HeldVec};

use crate::filter::ascii_hex::decode_hex_digit;
use crate::held::shared;
use crate::object::Origin;
use crate::reader::SyntaxReader;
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

    /// The name at `reader`, its escapes decoded, held of `origin`'s budget.
    pub(crate) fn read(reader: &mut SyntaxReader<'a>, origin: Origin<'a>) -> Option<Self> {
        match Self::decoded(read_text(reader)?, origin.budget()) {
            Ok(name) => Some(name),
            Err(exhausted) => {
                origin.refused(exhausted);
                None
            }
        }
    }

    /// The name whose text, escapes included, is `text`, its decoded bytes
    /// held of `budget`.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] when the budget refuses the decoded bytes.
    pub(crate) fn decoded(text: &'a [u8], budget: Option<&Budget>) -> Result<Self, Exhausted> {
        if !text.contains(&b'#') {
            return Ok(Self::new(text));
        }
        let mut value = HeldVec::with_capacity(budget, text.len())?;
        let mut reader = SyntaxReader::new(text);
        while let Some(byte) = reader.read_byte() {
            let escaped = match reader.peek_bytes(2) {
                Some(&[high, low]) if byte == b'#' => {
                    decode_hex_digit(high).zip(decode_hex_digit(low))
                }
                _ => None,
            };
            match escaped {
                Some((high, low)) => {
                    reader.skip_bytes(2);
                    value.push((high << 4) | low)?;
                }
                None => value.push(byte)?,
            }
        }
        Ok(Self(Value::Owned(shared(value)?)))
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

/// The text of the name at `reader`: the regular characters after its
/// solidus, escapes undecoded.
pub(crate) fn read_text<'a>(reader: &mut SyntaxReader<'a>) -> Option<&'a [u8]> {
    reader.forward_tag(b"/")?;
    reader.span(|reader| {
        reader.forward_while(is_regular_character);
        Some(())
    })
}

#[derive(Clone)]
enum Value<'a> {
    Borrowed(&'a [u8]),
    /// Decoded bytes, held of the budget for as long as a clone lives.
    Owned(Arc<HeldVec<u8>>),
}
