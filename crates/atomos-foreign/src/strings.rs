// SPDX-License-Identifier: Apache-2.0

//! A text across the border with C: a Rust text is a length and any bytes,
//! a C string ends at its first NUL. A text handed to a C library that
//! holds a NUL would be read shorter than it is -- a name cut at the NUL
//! names something else -- so it is refused, at the NUL's byte; a C string
//! a library hands back is read as UTF-8, as every text of atomos is, or
//! refused at its first byte that is not.

use std::ffi::{CStr, CString};

atomos_error::error! {
    /// A text that holds a NUL, which C would end the string at.
    #[error("the text holds a NUL at byte {offset}, where a C string would end")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct InteriorNul {
        /// The byte the first NUL is at, counted from zero.
        offset: usize,
    }
}

impl InteriorNul {
    /// The byte the first NUL is at, counted from zero.
    #[must_use]
    pub fn offset(&self) -> usize {
        self.offset
    }
}

atomos_error::error! {
    /// A C string that is not UTF-8.
    #[error("the C string is not UTF-8 from byte {offset}")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct NotUtf8 {
        /// The first byte that is no part of a character, counted from zero.
        offset: usize,
    }
}

impl NotUtf8 {
    /// The first byte that is no part of a character, counted from zero:
    /// the bytes before it are UTF-8.
    #[must_use]
    pub fn offset(&self) -> usize {
        self.offset
    }
}

/// `text` as a C string, ended by its one NUL.
///
/// # Errors
///
/// [`InteriorNul`], where `text` holds a NUL.
pub fn c_string(text: &str) -> Result<CString, InteriorNul> {
    CString::new(text).map_err(|refused| InteriorNul {
        offset: refused.nul_position(),
    })
}

/// The C string `string` as a text.
///
/// # Errors
///
/// [`NotUtf8`], where `string` is not UTF-8.
pub fn text(string: &CStr) -> Result<&str, NotUtf8> {
    string.to_str().map_err(|refused| NotUtf8 {
        offset: refused.valid_up_to(),
    })
}

#[cfg(test)]
mod tests {
    use std::ffi::{CStr, CString};

    use proptest::prelude::*;

    use super::{InteriorNul, NotUtf8, c_string, text};

    /// Verifies: REQ-BINDING-3. Technique: boundary values -- no text, a NUL
    /// first, in the middle and last, two of them, and characters of one to
    /// four bytes. Oracle: the specification -- a text without a NUL is
    /// handed over byte for byte with one NUL after it; with one, it is
    /// refused at its first.
    #[test]
    fn a_text_with_a_nul_is_refused_at_its_first() {
        assert_eq!(c_string("").map(CString::into_bytes_with_nul), Ok(vec![0]));
        let whole = "a\u{e9}\u{20ac}\u{1f600}";
        assert_eq!(
            c_string(whole).map(CString::into_bytes),
            Ok(whole.as_bytes().to_vec())
        );
        for (refused, offset) in [("\0a", 0), ("a\0b", 1), ("ab\0", 2), ("\u{e9}\0\0", 2)] {
            assert_eq!(
                c_string(refused),
                Err(InteriorNul { offset }),
                "{refused:?}"
            );
        }
        let said = c_string("a\0").expect_err("refused").to_string();
        assert_eq!(
            said,
            "the text holds a NUL at byte 1, where a C string would end"
        );
    }

    /// Verifies: REQ-BINDING-4. Technique: boundary values -- no text, a
    /// character of each length, a byte that starts no character first, in
    /// the middle and last, and a character cut short. Oracle: the
    /// specification -- UTF-8 is read as it is, and anything else refused
    /// at its first byte that is no part of a character.
    #[test]
    fn a_c_string_is_read_as_utf_8_or_refused_at_its_first_bad_byte() {
        assert_eq!(text(c""), Ok(""));
        assert_eq!(
            text(c"a\u{e9}\u{20ac}\u{1f600}"),
            Ok("a\u{e9}\u{20ac}\u{1f600}")
        );
        for (bytes, offset) in [
            (&b"\xffab\0"[..], 0),
            (b"ab\x80cd\0", 2),
            (b"abc\xff\0", 3),
            (b"a\xe2\x82\0", 1),
            (b"\xc3\xa9\xc3\0", 2),
        ] {
            let string = CStr::from_bytes_with_nul(bytes).expect("one NUL, last");
            assert_eq!(text(string), Err(NotUtf8 { offset }), "{bytes:?}");
        }
        let refused = text(c"a\xff").expect_err("refused");
        assert_eq!(refused.offset(), 1);
        assert_eq!(refused.to_string(), "the C string is not UTF-8 from byte 1");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-BINDING-3, REQ-BINDING-4. Technique: property-based,
        /// any text. Oracle: the round trip -- a text without a NUL comes
        /// back from C as it went; one with a NUL is refused at the first,
        /// as the text's own search finds it.
        #[test]
        fn any_text_comes_back_from_c_as_it_went_or_is_refused_at_its_nul(
            written in "\\PC*\\x00?\\PC*",
        ) {
            if let Some(offset) = written.find('\0') {
                prop_assert_eq!(c_string(&written), Err(InteriorNul { offset }));
                prop_assert_eq!(c_string(&written).map_err(|nul| nul.offset()), Err(offset));
            } else {
                let string = c_string(&written).expect("no NUL");
                prop_assert_eq!(text(&string), Ok(written.as_str()));
            }
        }
    }
}
