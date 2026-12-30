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

use atomos_budget::{Budget, Exhausted};
use atomos_secret::{Buffer, Bytes};

use crate::diagnostic::Code;
use crate::encryption::{CryptFilter, DECRYPTION_ROOM, Security};
use crate::filter::ascii_hex::decode_hex_digit;
use crate::held::{HeldVec, shared};
use crate::object::{ObjectIdentifier, Origin};
use crate::reader::Reader;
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
    pub(crate) fn read(reader: &mut Reader<'a>, origin: Origin<'a>) -> Option<Self> {
        let budget = origin.budget();
        let value = if reader.peek_byte()? == b'(' {
            read_literal(reader.span(skip_literal)?, budget)?
        } else {
            read_hex(reader.span(skip_hex)?, budget)?.and_then(Value::owned)
        };
        let value = match value {
            Ok(value) => value,
            Err(exhausted) => {
                origin.refused(exhausted);
                return None;
            }
        };
        let value = match origin.encrypted_object() {
            Some((security, object)) => decrypted(&value, security, object, origin)?,
            None => value,
        };
        Some(Self { value, origin })
    }
}

/// `value`, a string of the encrypted document's object `object`, as the
/// document's string filter decrypts it: as it is under `/Identity`, its
/// plaintext held of the document's budget under a cipher, and none where
/// it does not decrypt or the budget refuses its room -- each said.
fn decrypted<'a>(
    value: &Value<'a>,
    security: &Security,
    object: ObjectIdentifier,
    origin: Origin<'a>,
) -> Option<Value<'a>> {
    let filter = security.string_filter(object);
    if filter == CryptFilter::Identity {
        return Some(value.clone());
    }
    let sealed = value.bytes();
    let mut plain = HeldVec::new(origin.budget()?);
    let room = sealed.len() + DECRYPTION_ROOM;
    // The room refused, or the plaintext's own share: either is the
    // budget's refusal, said once.
    let held = plain
        .writing(room, |out| security.decrypt(filter, object, sealed, out))
        .map(|ran| ran.ok().map(|()| plain))
        .and_then(|plain| plain.map(Value::owned).transpose());
    let Some(value) = held.map_err(|exhausted| origin.refused(exhausted)).ok()? else {
        origin.record(Code::DecryptionFailed);
        return None;
    };
    Some(value)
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

/// `text` in `PDFDocEncoding` (Annex D), each character as the code the
/// encoding gives it; none where a character has none: a password of the
/// standard security handler's revisions 2 to 4, which read it so. The
/// encoding gives one byte a character, so the password is written in
/// place into secret memory of its characters' count, made at once and
/// never grown (decision 0156): no byte of it stands outside
/// `atomos-secret`, and the memory is wiped when it goes -- on a character
/// the encoding has no code for, too.
pub(crate) fn pdf_doc_encoded(text: &str) -> Option<Bytes> {
    let count = text.chars().count();
    let mut encoded = Buffer::with_capacity(count);
    encoded.resize(count);
    for (into, character) in encoded.expose_secret_mut().iter_mut().zip(text.chars()) {
        *into = pdf_doc_code(character)?;
    }
    Some(Bytes::from(encoded))
}

/// The code `PDFDocEncoding` gives `character`, if any: every one of the
/// 256 codes is looked at, whichever matches, so that how long it takes
/// says nothing of the character -- a password's.
fn pdf_doc_code(character: char) -> Option<u8> {
    let mut found = None;
    for (code, &decoded) in (0..=u8::MAX).zip(pdf_doc_encoding::PDF_DOC_ENCODING.iter()) {
        if decoded == Some(character) {
            found = Some(code);
        }
    }
    found
}

/// Moves over a string, literal where it opens with `(`, hexadecimal
/// otherwise.
pub(super) fn skip(reader: &mut Reader<'_>) -> Option<()> {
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
    /// The bytes.
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Borrowed(value) => value,
            Self::Owned(value) => value,
        }
    }

    /// Decoded bytes, shared by the string's clones.
    fn owned(bytes: HeldVec<u8>) -> Result<Self, Exhausted> {
        Ok(Self::Owned(shared(bytes)?))
    }
}

fn skip_hex(reader: &mut Reader<'_>) -> Option<()> {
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

fn skip_literal(reader: &mut Reader<'_>) -> Option<()> {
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
    let mut reader = Reader::new(text);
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
fn read_octal(reader: &mut Reader<'_>, first: u8) -> u8 {
    let mut code = first.wrapping_sub(b'0');
    for _ in 0..2 {
        let Some(digit) = reader.eat(|byte| matches!(byte, b'0'..=b'7')) else {
            break;
        };
        code = code.wrapping_mul(8).wrapping_add(digit.wrapping_sub(b'0'));
    }
    code
}

#[cfg(test)]
mod tests {
    use atomos_secret::Bytes;

    use super::pdf_doc_encoded;

    /// The encoder's type, held at compile time: a function handing out a
    /// plain `Vec<u8>` would not coerce to it, so the password cannot leave
    /// `atomos-secret` without this line failing to compile.
    const ENCODER: fn(&str) -> Option<Bytes> = pdf_doc_encoded;

    /// Verifies: REQ-PDF-219. Technique: known answers and equivalence
    /// partitioning (ASCII, characters of `PDFDocEncoding`'s upper half, one
    /// it has no code for, the empty password). Oracle: ISO 32000-2
    /// Annex D, Table D.2: one byte a character, U+00E4 0xE4, U+20AC 0xA0, U+2014
    /// 0x84; and decision 0156: the result is the secret type, a box of
    /// the password's character count.
    #[test]
    fn a_password_is_encoded_into_a_secret_box_of_its_character_count() {
        let encoded = ENCODER("p\u{e4}ss\u{20ac}\u{2014}").expect("encodable");
        assert_eq!(
            encoded.expose_secret().len(),
            "p\u{e4}ss\u{20ac}\u{2014}".chars().count()
        );
        assert_eq!(
            encoded.expose_secret(),
            &[b'p', 0xe4, b's', b's', 0xa0, 0x84][..]
        );
        assert_eq!(
            pdf_doc_encoded("user").expect("ASCII").expose_secret(),
            b"user"
        );
        assert_eq!(pdf_doc_encoded("").expect("empty").expose_secret(), b"");
        assert!(pdf_doc_encoded("\u{4e00}").is_none());
        assert!(pdf_doc_encoded("ok\u{4e00}").is_none());
    }
}
