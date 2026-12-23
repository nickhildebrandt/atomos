// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `object::string` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the hexadecimal strings decoded here rather than by
// the filter, the decoding made total once the extent is known, and the
// unchecked slicing replaced are atomos's own.

//! Strings (ISO 32000-2 section 7.3.4).
//!
//! A string is a sequence of bytes, written in one of two forms.
//!
//! A *literal string* (7.3.4.2) is enclosed in parentheses; balanced pairs
//! of parentheses inside it need no escape, so `(a (b) c)` is `a (b) c`. A
//! reverse solidus escapes: `\n`, `\r`, `\t`, `\b` and `\f` are LF, CR, HT,
//! BS and FF; `\(`, `\)` and `\\` are the characters themselves; `\ddd`,
//! one to three octal digits, is the byte of that code, its high-order
//! overflow ignored (`\777` is 0xFF); a reverse solidus before an
//! end-of-line marker continues the line, both left out; before any other
//! byte it is ignored. An end-of-line marker not so escaped -- CR, LF or CR
//! LF -- is read as one LF.
//!
//! A *hexadecimal string* (7.3.4.3) is enclosed in angle brackets and
//! holds pairs of hexadecimal digits, either case, white space between them
//! ignored; an odd final digit is read as if followed by `0`.
//!
//! A literal string without escapes or end-of-line markers borrows the
//! file's bytes; any other is copied decoded. A string whose closing
//! delimiter is missing, or a hexadecimal string with a byte that is
//! neither a digit nor white space, is no string.

use core::borrow::Borrow;
use core::fmt::{Debug, Display, Formatter};
use core::hash::{Hash, Hasher};
use core::ops::Deref;

use crate::filter::ascii_hex::decode_hex_digit;
use crate::reader::Reader;
use crate::trivia::is_white_space_character;

/// A string's bytes, compared byte for byte.
#[derive(Clone)]
pub struct String<'a>(Value<'a>);

impl<'a> String<'a> {
    /// The string's bytes, escapes decoded.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.as_ref()
    }

    /// The string at `r`, literal where it opens with `(`, hexadecimal
    /// otherwise.
    pub(crate) fn read(r: &mut Reader<'a>) -> Option<Self> {
        let value = if r.peek_byte()? == b'(' {
            read_literal(r.span(skip_literal)?)?
        } else {
            Value::Owned(read_hex(r.span(skip_hex)?)?)
        };
        Some(Self(value))
    }
}

impl Deref for String<'_> {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_ref()
    }
}

impl AsRef<[u8]> for String<'_> {
    fn as_ref(&self) -> &[u8] {
        match &self.0 {
            Value::Borrowed(value) => value,
            Value::Owned(value) => value,
        }
    }
}

impl Borrow<[u8]> for String<'_> {
    fn borrow(&self) -> &[u8] {
        self.as_ref()
    }
}

impl PartialEq for String<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.as_ref() == other.as_ref()
    }
}

impl Eq for String<'_> {}

impl Hash for String<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_ref().hash(state);
    }
}

/// The bytes, as a list of numbers.
impl Debug for String<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        Debug::fmt(self.as_ref(), f)
    }
}

/// The bytes as quoted text where they are UTF-8, as a list of numbers
/// otherwise.
impl Display for String<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        match core::str::from_utf8(self.as_bytes()) {
            Ok(text) => write!(f, "{text:?}"),
            Err(_) => write!(f, "{:?}", self.as_bytes()),
        }
    }
}

/// Moves over a string, literal where it opens with `(`, hexadecimal
/// otherwise.
pub(super) fn skip(r: &mut Reader<'_>) -> Option<()> {
    if r.peek_tag(b"(").is_some() {
        skip_literal(r)
    } else {
        skip_hex(r)
    }
}

#[derive(Clone)]
enum Value<'a> {
    Borrowed(&'a [u8]),
    Owned(Vec<u8>),
}

fn skip_hex(r: &mut Reader<'_>) -> Option<()> {
    r.forward_tag(b"<")?;
    r.forward_while(|byte| byte.is_ascii_hexdigit() || is_white_space_character(byte));
    r.forward_tag(b">")
}

/// The bytes of `token`, a hexadecimal string with its brackets.
fn read_hex(token: &[u8]) -> Option<Vec<u8>> {
    let digits = token.strip_prefix(b"<")?.strip_suffix(b">")?;
    let mut value = Vec::with_capacity(digits.len().div_ceil(2));
    let mut high = None;
    for digit in digits.iter().copied().filter_map(decode_hex_digit) {
        match high.take() {
            None => high = Some(digit),
            Some(high) => value.push((high << 4) | digit),
        }
    }
    if let Some(high) = high {
        value.push(high << 4);
    }
    Some(value)
}

fn skip_literal(r: &mut Reader<'_>) -> Option<()> {
    r.forward_tag(b"(")?;
    let mut open = 1_usize;
    while open > 0 {
        match r.read_byte()? {
            b'\\' => {
                r.read_byte()?;
            }
            b'(' => open = open.checked_add(1)?,
            b')' => open = open.checked_sub(1)?,
            _ => {}
        }
    }
    Some(())
}

/// The bytes of `token`, a literal string with its parentheses.
fn read_literal(token: &[u8]) -> Option<Value<'_>> {
    let text = token.strip_prefix(b"(")?.strip_suffix(b")")?;
    if !text
        .iter()
        .any(|byte| matches!(byte, b'\\' | b'\n' | b'\r'))
    {
        return Some(Value::Borrowed(text));
    }
    let mut r = Reader::new(text);
    let mut value = Vec::with_capacity(text.len());
    loop {
        if r.read_eol().is_some() {
            value.push(b'\n');
            continue;
        }
        let Some(byte) = r.read_byte() else {
            break;
        };
        if byte != b'\\' {
            value.push(byte);
            continue;
        }
        if r.read_eol().is_some() {
            continue;
        }
        // The walk that found the string's end paired every reverse
        // solidus with the byte after it, so one follows.
        let escaped = r.read_byte().map(|escaped| match escaped {
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'b' => 0x08,
            b'f' => 0x0c,
            b'0'..=b'7' => read_octal(&mut r, escaped),
            other => other,
        });
        value.extend(escaped);
    }
    Some(Value::Owned(value))
}

/// The byte of an octal escape whose first digit is `first`, reading up
/// to two more; the code's high-order overflow is ignored (7.3.4.2), which
/// the wrapping arithmetic is.
fn read_octal(r: &mut Reader<'_>, first: u8) -> u8 {
    let mut code = first.wrapping_sub(b'0');
    for _ in 0..2 {
        let Some(digit) = r.eat(|byte| matches!(byte, b'0'..=b'7')) else {
            break;
        };
        code = code.wrapping_mul(8).wrapping_add(digit.wrapping_sub(b'0'));
    }
    code
}
