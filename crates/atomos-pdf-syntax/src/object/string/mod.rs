// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `object::string` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the hexadecimal strings decoded here rather than by
// the filter, the decoding made total once the extent is known, the
// decoded bytes held of the document's budget, the unchecked slicing
// replaced, and the string's origin kept for its text's decode (`text`)
// are atomos's own.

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
//! file's bytes; any other is copied decoded, into room its token's length
//! bounds, reserved of the document's budget before it is allocated
//! (REQ-PDF-5), with the record that shares it among the string's clones. Where the budget refuses
//! the room, the string is not read, said as
//! [`Code::BudgetExhausted`](crate::diagnostic::Code::BudgetExhausted). A
//! string whose closing delimiter is missing, or a hexadecimal string with
//! a byte that is neither a digit nor white space, is no string.
//!
//! A string a person reads -- a *text string* (section 7.9.2.2) -- is
//! read as text by [`String::text`], the one decoder of the three
//! encodings its first bytes name (`text`); the string keeps where it was
//! read, so that its text is held of the same document's budget and what
//! the decode repaired is said with the same document.

mod pdf_doc_encoding;
mod text;

use core::borrow::Borrow;
use core::fmt::{Debug, Display, Formatter};
use core::hash::{Hash, Hasher};
use core::ops::Deref;
use std::sync::Arc;

use atomos_budget::{Budget, Exhausted, HeldVec};

use crate::filter::ascii_hex::decode_hex_digit;
use crate::held::shared;
use crate::object::Origin;
use crate::reader::SyntaxReader;
use crate::trivia::is_white_space_character;

pub use crate::object::string::text::Text;

/// A string's bytes, compared byte for byte.
#[derive(Clone)]
pub struct String<'a> {
    value: Value<'a>,
    /// Where the string was read: what its text is held of, and where
    /// what the text's decode met is said.
    origin: Origin<'a>,
}

impl<'a> String<'a> {
    /// The string's bytes, escapes decoded.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.as_ref()
    }

    /// The string read as a text string (section 7.9.2.2): its bytes
    /// decoded by the encoding its first bytes name -- UTF-16BE after
    /// `FE FF`, UTF-8 after `EF BB BF`, `PDFDocEncoding` otherwise -- the
    /// mark and every language escape left out ([`Text`]). The text's
    /// bytes are reserved of the budget of the document the string was
    /// read from before they are allocated (REQ-PDF-5), and what the
    /// clause does not define is read one way and said with that
    /// document, of the object the string is in; a string read from bytes
    /// on their own is held of no budget.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] where the document's budget refuses the text's bytes,
    /// said as [`Code::BudgetExhausted`](crate::diagnostic::Code::BudgetExhausted).
    pub fn text(&self) -> Result<Text, Exhausted> {
        Text::decode(self.as_bytes(), self.origin)
    }

    /// The string at `reader`, literal where it opens with `(`, hexadecimal
    /// otherwise, its decoded bytes held of `origin`'s budget.
    pub(crate) fn read(reader: &mut SyntaxReader<'a>, origin: Origin<'a>) -> Option<Self> {
        let budget = origin.budget();
        let value = if reader.peek_byte()? == b'(' {
            read_literal(reader.span(skip_literal)?, budget)?
        } else {
            read_hex(reader.span(skip_hex)?, budget)?.and_then(Value::owned)
        };
        match value {
            Ok(value) => Some(Self { value, origin }),
            Err(exhausted) => {
                origin.refused(exhausted);
                None
            }
        }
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
        match &self.value {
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
pub(super) fn skip(reader: &mut SyntaxReader<'_>) -> Option<()> {
    if reader.peek_tag(b"(").is_some() {
        skip_literal(reader)
    } else {
        skip_hex(reader)
    }
}

#[derive(Clone)]
enum Value<'a> {
    Borrowed(&'a [u8]),
    /// Decoded bytes, held of the budget for as long as a clone lives.
    Owned(Arc<HeldVec<u8>>),
}

impl Value<'_> {
    /// Decoded bytes, shared by the string's clones.
    fn owned(bytes: HeldVec<u8>) -> Result<Self, Exhausted> {
        Ok(Self::Owned(shared(bytes)?))
    }
}

fn skip_hex(reader: &mut SyntaxReader<'_>) -> Option<()> {
    reader.forward_tag(b"<")?;
    reader.forward_while(|byte| byte.is_ascii_hexdigit() || is_white_space_character(byte));
    reader.forward_tag(b">")
}

/// The bytes of `token`, a hexadecimal string with its brackets, held of
/// `budget`: half a byte a digit, rounded up.
fn read_hex(token: &[u8], budget: Option<&Budget>) -> Option<Result<HeldVec<u8>, Exhausted>> {
    let digits = token.strip_prefix(b"<")?.strip_suffix(b">")?;
    Some(decode_hex(digits, budget))
}

/// The bytes of a hexadecimal string's `digits`, held of `budget`.
fn decode_hex(digits: &[u8], budget: Option<&Budget>) -> Result<HeldVec<u8>, Exhausted> {
    let mut value = HeldVec::with_capacity(budget, digits.len().div_ceil(2))?;
    let mut high = None;
    for digit in digits.iter().copied().filter_map(decode_hex_digit) {
        match high.take() {
            None => high = Some(digit),
            Some(high) => value.push((high << 4) | digit)?,
        }
    }
    if let Some(high) = high {
        value.push(high << 4)?;
    }
    Ok(value)
}

fn skip_literal(reader: &mut SyntaxReader<'_>) -> Option<()> {
    reader.forward_tag(b"(")?;
    let mut open = 1_usize;
    while open > 0 {
        match reader.read_byte()? {
            b'\\' => {
                reader.read_byte()?;
            }
            b'(' => open = open.checked_add(1)?,
            b')' => open = open.checked_sub(1)?,
            _ => {}
        }
    }
    Some(())
}

/// The bytes of `token`, a literal string with its parentheses; where it
/// is copied, held of `budget`: no more bytes than the text's.
fn read_literal<'a>(
    token: &'a [u8],
    budget: Option<&Budget>,
) -> Option<Result<Value<'a>, Exhausted>> {
    let text = token.strip_prefix(b"(")?.strip_suffix(b")")?;
    if !text
        .iter()
        .any(|byte| matches!(byte, b'\\' | b'\n' | b'\r'))
    {
        return Some(Ok(Value::Borrowed(text)));
    }
    Some(decode_literal(text, budget).and_then(Value::owned))
}

/// The bytes of a literal string's `text`, which has escapes or ends of
/// lines, held of `budget`: no more than the text's.
fn decode_literal(text: &[u8], budget: Option<&Budget>) -> Result<HeldVec<u8>, Exhausted> {
    let mut reader = SyntaxReader::new(text);
    let mut value = HeldVec::with_capacity(budget, text.len())?;
    loop {
        if reader.read_end_of_line().is_some() {
            value.push(b'\n')?;
            continue;
        }
        let Some(byte) = reader.read_byte() else {
            break;
        };
        if byte != b'\\' {
            value.push(byte)?;
            continue;
        }
        if reader.read_end_of_line().is_some() {
            continue;
        }
        // The walk that found the string's end paired every reverse
        // solidus with the byte after it, so one follows.
        let escaped = reader.read_byte().map(|escaped| match escaped {
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'b' => 0x08,
            b'f' => 0x0c,
            b'0'..=b'7' => read_octal(&mut reader, escaped),
            other => other,
        });
        value.extend(escaped)?;
    }
    Ok(value)
}

/// The byte of an octal escape whose first digit is `first`, reading up
/// to two more; the code's high-order overflow is ignored (7.3.4.2), which
/// the wrapping arithmetic is.
fn read_octal(reader: &mut SyntaxReader<'_>, first: u8) -> u8 {
    let mut code = first.wrapping_sub(b'0');
    for _ in 0..2 {
        let Some(digit) = reader.eat(|byte| matches!(byte, b'0'..=b'7')) else {
            break;
        };
        code = code.wrapping_mul(8).wrapping_add(digit.wrapping_sub(b'0'));
    }
    code
}
