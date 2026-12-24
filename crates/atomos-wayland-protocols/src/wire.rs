// SPDX-License-Identifier: Apache-2.0

//! The string a message carries, as the Wayland wire carries it:
//! [`WireString`].
//!
//! The wire carries a string as its UTF-8 bytes and a NUL after them, so a
//! NUL inside one is a string it cannot carry: libwayland's C library would
//! cut it there, and `wayland-backend` refuses to send the message at all.
//! A `WireString` is UTF-8 with no NUL in it, by how it is made:
//!
//! - from text, refusing a NUL where it is made ([`WireString::new`]);
//! - from a literal, checked as the program is compiled
//!   ([`WireString::literal`]);
//! - from a string the wire delivered, which holds no NUL by the wire's own
//!   grammar and is held to UTF-8 ([`WireString::try_from`] a `CString`);
//! - from another, cut ([`WireString::truncated`]).
//!
//! Every generated method that sends a string takes one, and every
//! generated reader hands one over, so neither sending nor what a receiver
//! does with a string has a failure of its own: a string that cannot be
//! sent is the failure of whoever made it, at the place it was made.

use std::borrow::Cow;
use std::ffi::CString;
use std::fmt;
use std::num::NonZero;

/// A string the Wayland wire can carry: UTF-8 with no NUL in it; the
/// empty one by default.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct WireString(Cow<'static, str>);

/// Why a text is no [`WireString`]: it holds a NUL, which the wire ends a
/// string at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the text holds a NUL at byte {at}, which no Wayland string can carry")]
pub struct InteriorNul {
    /// The byte of the text the first NUL is at.
    pub at: usize,
}

/// Why a string the wire delivered is no [`WireString`]: its bytes are no
/// UTF-8, which every Wayland string is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the string holds a byte that is no UTF-8 at byte {at}")]
pub struct NotUtf8 {
    /// The first byte that is no part of a UTF-8 character.
    pub at: usize,
}

impl WireString {
    /// `text`, as the wire carries it.
    ///
    /// # Errors
    ///
    /// [`InteriorNul`] where `text` holds a NUL.
    pub fn new(text: &str) -> Result<Self, InteriorNul> {
        match text.bytes().position(|byte| byte == 0) {
            Some(at) => Err(InteriorNul { at }),
            None => Ok(Self(Cow::Owned(text.to_owned()))),
        }
    }

    /// The literal `text`, for a `const` item: there the check below runs
    /// as the program is compiled, and a NUL in the literal is a compiler
    /// error, never a failure of the program.
    ///
    /// # Panics
    ///
    /// Where `text` holds a NUL -- at compile time in a `const` item, the
    /// one place this is for.
    #[must_use]
    pub const fn literal(text: &'static str) -> Self {
        let bytes = text.as_bytes();
        let mut at = 0;
        while at < bytes.len() {
            assert!(bytes[at] != 0, "a Wayland string's literal holds no NUL");
            at += 1;
        }
        Self(Cow::Borrowed(text))
    }

    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The string cut to at most `bytes` bytes, at the boundary of a
    /// character: what is left of a string with no NUL has none either.
    #[must_use]
    pub fn truncated(self, bytes: usize) -> Self {
        if self.0.len() <= bytes {
            return self;
        }
        let end = self.0.floor_char_boundary(bytes);
        Self(Cow::Owned(self.0[..end].to_owned()))
    }
}

impl TryFrom<&str> for WireString {
    type Error = InteriorNul;

    fn try_from(text: &str) -> Result<Self, InteriorNul> {
        Self::new(text)
    }
}

impl TryFrom<String> for WireString {
    type Error = InteriorNul;

    fn try_from(text: String) -> Result<Self, InteriorNul> {
        Self::new(&text)
    }
}

/// A string as the wire delivered it: a `CString` holds no NUL, and so
/// only its UTF-8 is checked.
impl TryFrom<CString> for WireString {
    type Error = NotUtf8;

    fn try_from(string: CString) -> Result<Self, NotUtf8> {
        string
            .into_string()
            .map(|text| Self(Cow::Owned(text)))
            .map_err(|error| NotUtf8 {
                at: error.utf8_error().valid_up_to(),
            })
    }
}

impl From<WireString> for CString {
    fn from(string: WireString) -> Self {
        // No byte of a `WireString` is 0, so none is passed over.
        Self::from(
            string
                .0
                .bytes()
                .filter_map(NonZero::new)
                .collect::<Vec<NonZero<u8>>>(),
        )
    }
}

impl From<WireString> for String {
    fn from(string: WireString) -> Self {
        string.0.into_owned()
    }
}

impl PartialEq<str> for WireString {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for WireString {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl fmt::Debug for WireString {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), formatter)
    }
}

impl fmt::Display for WireString {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::CString;

    use super::{InteriorNul, NotUtf8, WireString};

    #[test]
    fn the_default_is_the_empty_string() {
        // Boundary: no text at all. Oracle: the wire's form of "", one NUL.
        assert_eq!(WireString::default(), WireString::new("").expect("no NUL"));
        assert_eq!(
            CString::from(WireString::default()).as_bytes_with_nul(),
            b"\0"
        );
    }

    #[test]
    fn a_text_without_a_nul_is_carried_as_written() {
        // Partition: text of no NUL, the empty text and text past ASCII.
        // Oracle: the wire's form, the text's bytes and a NUL after them.
        for text in ["HDMI-A-1", "", "Bildschirm \u{fc}ber"] {
            let string = WireString::new(text).expect("no NUL");
            assert_eq!(string.as_str(), text);
            assert_eq!(string.to_string(), text);
            assert_eq!(String::from(string.clone()), text);
            assert!(string == *text && string == text && string != "other");
            assert_eq!(format!("{string:?}"), format!("{text:?}"));
            assert_eq!(
                CString::from(string).as_bytes_with_nul(),
                [text.as_bytes(), b"\0"].concat()
            );
        }
    }

    #[test]
    fn a_text_with_a_nul_is_refused_where_it_is_made_at_its_first_nul() {
        // Boundary: a NUL first, inside and last. Oracle: the wire's
        // grammar, which ends a string at its first NUL.
        for (text, at) in [("\0a", 0), ("ab\0c\0", 2), ("abc\0", 3)] {
            assert_eq!(WireString::new(text), Err(InteriorNul { at }));
            assert_eq!(WireString::try_from(text), Err(InteriorNul { at }));
            assert_eq!(
                WireString::try_from(text.to_owned()),
                Err(InteriorNul { at })
            );
        }
        assert_eq!(
            InteriorNul { at: 2 }.to_string(),
            "the text holds a NUL at byte 2, which no Wayland string can carry"
        );
    }

    #[test]
    fn a_literal_is_the_text_it_names() {
        // Partition: made as the program is compiled, in a `const` item,
        // and as it runs, as no caller does. Oracle: the text, and one
        // made from it by `new`.
        const SEAT: WireString = WireString::literal("seat0");
        assert_eq!(SEAT, WireString::new("seat0").expect("no NUL"));
        assert_eq!(SEAT.as_str(), "seat0");
        assert_eq!(String::from(SEAT), "seat0");
        let named = WireString::literal("HDMI-A-1");
        assert_eq!(named, WireString::new("HDMI-A-1").expect("no NUL"));
    }

    #[test]
    #[should_panic(expected = "a Wayland string's literal holds no NUL")]
    fn a_literal_with_a_nul_is_refused() {
        // Boundary: the check a `const` item makes at compile time, made at
        // run time here so that it can be seen to refuse.
        let _ = WireString::literal("seat\0");
    }

    #[test]
    fn a_string_the_wire_delivered_is_held_to_utf_8() {
        // Partition: UTF-8, and a byte that is none after two that are.
        // Oracle: the UTF-8 grammar.
        let delivered = CString::new("Fen\u{ea}tre").expect("no NUL");
        assert_eq!(
            WireString::try_from(delivered).map(|string| string.to_string()),
            Ok("Fen\u{ea}tre".to_owned())
        );
        let broken = CString::new(b"ab\xffc".to_vec()).expect("no NUL");
        assert_eq!(WireString::try_from(broken), Err(NotUtf8 { at: 2 }));
        assert_eq!(
            NotUtf8 { at: 2 }.to_string(),
            "the string holds a byte that is no UTF-8 at byte 2"
        );
    }

    #[test]
    fn a_string_is_cut_at_a_character_s_boundary_at_or_below_the_bound() {
        // Boundary: under, at and over the bound, and a bound inside a
        // character of two bytes. Oracle: UTF-8's character boundaries.
        let text = || WireString::new("a\u{e9}b").expect("no NUL");
        assert_eq!(text().truncated(9).as_str(), "a\u{e9}b");
        assert_eq!(text().truncated(4).as_str(), "a\u{e9}b");
        assert_eq!(text().truncated(3).as_str(), "a\u{e9}");
        assert_eq!(text().truncated(2).as_str(), "a");
        assert_eq!(text().truncated(0).as_str(), "");
    }
}
