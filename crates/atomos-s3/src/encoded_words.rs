// SPDX-License-Identifier: Apache-2.0

//! Follows `s3s-rfc2047`: `crates/s3s-rfc2047/src/lib.rs`; text between words
//! kept and a word's charset read.
//!
//! A user metadata value (`x-amz-meta-*`) that is not ASCII, as S3 carries
//! it in a header: RFC 2047's encoded words, `=?UTF-8?B?...?=` and
//! `=?UTF-8?Q?...?=`: a value read with its words decoded ([`read`]), and
//! a value written as words where it cannot stand in a header as it is
//! ([`encoded`]).
//!
//! What changed against upstream, and why:
//!
//! - Text between words is kept. Upstream, given more than one word,
//!   decoded the words and dropped every other part of the value: `a
//!   =?UTF-8?B?Yg==?= =?UTF-8?B?Yw==?=` came out `bc`.
//! - The charset is read and must be UTF-8, the one S3 writes and an SDK
//!   sends; upstream passed over the charset and read any bytes as UTF-8.
//! - The white space between two adjacent words is dropped, and all other
//!   white space kept as written (RFC 2047 section 6.2), so that what
//!   [`encoded`] writes reads back as the value it was given, whatever the
//!   value; upstream trimmed the value and lost its outer space.
//! - A value is at most [`LONGEST`] bytes, where upstream allowed a
//!   mebibyte: S3 holds a request's user metadata to two kilobytes.
//! - Base64 is `atomos_cryptography::base64`'s, the one base64 of atomos.

use std::borrow::Cow;

use atomos_cryptography::base64;

/// The longest value read or written, in bytes: S3 holds all of a
/// request's user metadata to 2 KB, which encoded as words of base64 takes
/// fewer than 3,000 bytes; 8 KiB leaves room and bounds what a value costs.
pub const LONGEST: usize = 8 * 1024;

/// The longest encoded word RFC 2047 section 2 allows, in characters.
const LONGEST_WORD: usize = 75;

/// How a written word begins: UTF-8, in base64.
const OPENING: &str = "=?UTF-8?B?";

/// How a word ends.
const CLOSING: &str = "?=";

atomos_error::error! {
    /// Why a value cannot be read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// More bytes than [`LONGEST`].
        #[error("the value is longer than the {LONGEST} bytes a value may be")]
        Long,
        /// A word in a charset other than UTF-8.
        #[error("an encoded word is in a charset other than UTF-8")]
        Charset,
        /// A word in an encoding other than `B` and `Q`.
        #[error("an encoded word is in an encoding other than B and Q")]
        Encoding,
        /// A word whose text is not of its encoding.
        #[error("an encoded word's text is not of its encoding")]
        Text,
        /// Words whose bytes, put together, are not UTF-8.
        #[error("the encoded words' bytes are not UTF-8")]
        Utf8,
    }
}

/// A value with its encoded words decoded (RFC 2047 sections 5 and 6): a
/// part of the value between white space that has the shape
/// `=?charset?encoding?text?=` is a word, the white space between two
/// adjacent words is dropped, and every other part is kept as written.
///
/// # Errors
///
/// [`Error`]: a value longer than [`LONGEST`], a word in another charset
/// than UTF-8 or another encoding than `B` or `Q`, text not of its
/// encoding, and bytes that are not UTF-8.
pub fn read(value: &str) -> Result<String, Error> {
    if value.len() > LONGEST {
        return Err(Error::Long);
    }
    let mut decoded = Vec::with_capacity(value.len());
    // Whether the part before is a word: the white space between two
    // words is dropped.
    let mut after_word = false;
    let mut rest = value;
    while !rest.is_empty() {
        let (white, remainder) =
            rest.split_at(rest.len() - rest.trim_start_matches(is_space).len());
        let (token, after) =
            remainder.split_at(remainder.find(is_space).unwrap_or(remainder.len()));
        rest = after;
        let decoding = word(token)?;
        if !(after_word && decoding.is_some()) {
            decoded.extend_from_slice(white.as_bytes());
        }
        after_word = decoding.is_some();
        decoded.extend_from_slice(decoding.as_deref().unwrap_or(token.as_bytes()));
    }
    String::from_utf8(decoded).map_err(|_| Error::Utf8)
}

/// A token's bytes, if it has the shape of an encoded word: `=?`, a
/// charset, `?`, an encoding, `?`, text without `?` or space, `?=`.
fn word(token: &str) -> Result<Option<Vec<u8>>, Error> {
    let Some(inner) = token
        .strip_prefix("=?")
        .and_then(|rest| rest.strip_suffix("?="))
    else {
        return Ok(None);
    };
    let mut parts = inner.split('?');
    let (Some(charset), Some(encoding), Some(text), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Ok(None);
    };
    if !charset.eq_ignore_ascii_case("UTF-8") {
        return Err(Error::Charset);
    }
    let bytes = if encoding.eq_ignore_ascii_case("B") {
        base64::decode(text).map_err(|_| Error::Text)?
    } else if encoding.eq_ignore_ascii_case("Q") {
        quoted(text)?
    } else {
        return Err(Error::Encoding);
    };
    Ok(Some(bytes))
}

/// The bytes of a `Q` word's text (RFC 2047 section 4.2): `_` a space,
/// `=` and two hexadecimal digits a byte, any other printable character
/// itself.
fn quoted(text: &str) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let Some((&byte, after)) = rest.split_first() {
        rest = after;
        match byte {
            b'_' => bytes.push(b' '),
            b'=' => {
                let (digits, after) = rest.split_at_checked(2).ok_or(Error::Text)?;
                let [byte]: [u8; 1] =
                    atomos_hexadecimal::decode_either_case(digits).map_err(|_| Error::Text)?;
                bytes.push(byte);
                rest = after;
            }
            b'!'..=b'~' => bytes.push(byte),
            _ => return Err(Error::Text),
        }
    }
    Ok(bytes)
}

/// Whether `character` is white space between a value's parts: a space or
/// a tab, the white space a header's value holds.
fn is_space(character: char) -> bool {
    character == ' ' || character == '\t'
}

/// `value` as a header can carry it and [`read`] reads it back: as it is
/// where it is printable ASCII, begins and ends with no white space and
/// holds no `=?` -- which would read as the start of a word -- and
/// otherwise as UTF-8 words in base64, each at most 75 characters long
/// and split only between characters, with one space between two words.
#[must_use]
pub fn encoded(value: &str) -> Cow<'_, str> {
    let plain = value
        .bytes()
        .all(|byte| byte == b'\t' || (b' '..=b'~').contains(&byte))
        && !value.starts_with(is_space)
        && !value.ends_with(is_space)
        && !value.contains("=?");
    if plain {
        return Cow::Borrowed(value);
    }
    // The most bytes one word encodes: its base64 is four characters to
    // three bytes, within what a word leaves after its opening and closing.
    let most = (LONGEST_WORD - OPENING.len() - CLOSING.len()) / 4 * 3;
    let mut written = String::with_capacity(value.len() * 2);
    let mut rest = value;
    while !rest.is_empty() {
        let (part, after) = rest.split_at(rest.floor_char_boundary(most));
        if !written.is_empty() {
            written.push(' ');
        }
        written.push_str(OPENING);
        written.push_str(&base64::encode(part.as_bytes()));
        written.push_str(CLOSING);
        rest = after;
    }
    Cow::Owned(written)
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use proptest::prelude::*;

    use super::{CLOSING, Error, LONGEST, LONGEST_WORD, OPENING, encoded, read};

    // Partition: a value with no word is itself, its white space kept
    // (oracle: RFC 2047 section 6.2: only words are decoded).
    #[test]
    fn a_value_without_words_reads_as_itself() {
        for plain in [
            "",
            "hello world",
            "  two  spaces\t",
            "=?not a word",
            "a=?b",
            "=?a?b?=",
        ] {
            assert_eq!(read(plain).as_deref(), Ok(plain), "{plain:?}");
        }
    }

    // Partition: a B word and a Q word, in either case of their letters
    // (oracle: RFC 2047 sections 4.1 and 4.2, and its section 8 examples).
    #[test]
    fn b_and_q_words_read_as_the_text_they_encode() {
        assert_eq!(
            read("=?UTF-8?B?w6TDtsO8?=").as_deref(),
            Ok("\u{e4}\u{f6}\u{fc}")
        );
        assert_eq!(read("=?utf-8?q?a_b=C3=A4?=").as_deref(), Ok("a b\u{e4}"));
        assert_eq!(read("=?UTF-8?Q??=").as_deref(), Ok(""));
    }

    // RFC 2047 section 8's examples of white space: kept between a word and
    // text, dropped between two words.
    #[test]
    fn white_space_between_two_words_is_dropped_and_kept_beside_text() {
        assert_eq!(read("=?UTF-8?Q?a?= b").as_deref(), Ok("a b"));
        assert_eq!(read("=?UTF-8?Q?a?= =?UTF-8?Q?b?=").as_deref(), Ok("ab"));
        assert_eq!(read("=?UTF-8?Q?a?=  \t =?UTF-8?Q?b?=").as_deref(), Ok("ab"));
        assert_eq!(
            read("x =?UTF-8?Q?a?= =?UTF-8?Q?b?= y").as_deref(),
            Ok("x ab y")
        );
        assert_eq!(read(" =?UTF-8?Q?a?= ").as_deref(), Ok(" a "));
        assert_eq!(
            read("=?UTF-8?Q?a?= x =?UTF-8?Q?b?=").as_deref(),
            Ok("a x b")
        );
    }

    // A character split across two words is put together (RFC 2047 asks a
    // writer not to split one; a reader that joins the bytes reads both).
    #[test]
    fn a_character_split_across_two_words_is_put_together() {
        assert_eq!(
            read("=?UTF-8?Q?=C3?= =?UTF-8?Q?=A4?=").as_deref(),
            Ok("\u{e4}")
        );
    }

    // Partition: every refusal (oracle: the charset S3 writes, RFC 2047's
    // two encodings and their alphabets).
    #[test]
    fn words_of_another_charset_encoding_or_alphabet_are_refused() {
        assert_eq!(read("=?ISO-8859-1?Q?a?="), Err(Error::Charset));
        assert_eq!(read("=?UTF-8*en?Q?a?="), Err(Error::Charset));
        assert_eq!(read("=?UTF-8?X?a?="), Err(Error::Encoding));
        for text in [
            "=?UTF-8?B?***?=",
            "=?UTF-8?Q?=4?=",
            "=?UTF-8?Q?=GG?=",
            "=?UTF-8?Q?\u{e4}?=",
        ] {
            assert_eq!(read(text), Err(Error::Text), "{text:?}");
        }
        assert_eq!(read("=?UTF-8?Q?=FF?="), Err(Error::Utf8));
        assert_eq!(
            Error::Charset.to_string(),
            "an encoded word is in a charset other than UTF-8"
        );
    }

    // Boundary: a value of LONGEST bytes is read, one byte more refused.
    #[test]
    fn a_value_of_the_longest_length_is_read_and_one_byte_more_is_refused() {
        let longest = "a".repeat(LONGEST);
        assert_eq!(read(&longest).as_deref(), Ok(longest.as_str()));
        assert_eq!(read(&format!("{longest}a")), Err(Error::Long));
    }

    // Partition: what can stand in a header is written as it is.
    #[test]
    fn printable_ascii_is_written_as_it_is() {
        assert!(matches!(
            encoded("hello world"),
            Cow::Borrowed("hello world")
        ));
        assert!(matches!(encoded("a\tb"), Cow::Borrowed("a\tb")));
        assert!(matches!(encoded(""), Cow::Borrowed("")));
    }

    // Partition: what cannot -- past ASCII, a control character, outer
    // white space, `=?` -- is written as words.
    #[test]
    fn what_a_header_cannot_carry_as_it_is_is_written_as_words() {
        assert_eq!(encoded("\u{e4}"), "=?UTF-8?B?w6Q=?=");
        for value in ["a\u{0}b", " a", "a ", "\ta", "x=?y", "\u{7f}"] {
            let written = encoded(value);
            assert!(written.starts_with("=?UTF-8?B?"), "{value:?}: {written}");
            assert_eq!(read(&written).as_deref(), Ok(value));
        }
    }

    // Boundary: words are at most 75 characters, split between
    // characters; a value of four-byte characters splits too.
    #[test]
    fn long_values_are_split_into_words_of_at_most_seventy_five_characters() {
        for value in [
            "\u{e4}".repeat(200),
            "\u{1f600}".repeat(50),
            format!("{}\u{e4}", "a".repeat(44)),
        ] {
            let written = encoded(&value);
            let words: Vec<&str> = written.split(' ').collect();
            assert!(words.len() > 1, "{written}");
            assert!(
                words.iter().all(|word| word.len() <= LONGEST_WORD),
                "{written}"
            );
            assert_eq!(read(&written).as_deref(), Ok(value.as_str()));
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        // Property: whatever is written reads back as the value given.
        #[test]
        fn a_value_written_reads_back_as_itself(value in "\\PC{0,300}|[ \t=?a-c]{0,30}") {
            prop_assert_eq!(read(&encoded(&value)), Ok(value));
        }

        // Property: any text is read or refused, and what reads is
        // written as a value that reads the same.
        #[test]
        fn any_text_read_is_written_as_a_value_that_reads_the_same(text in "[=?QBUTF8utf ab_C3A4-]{0,60}|.{0,200}") {
            if let Ok(value) = read(&text) {
                prop_assert_eq!(read(&encoded(&value)), Ok(value));
            }
        }

        // Property: each word but the last carries the longest beginning
        // of what is left that is whole characters within what a word
        // holds (oracle: invariant; RFC 2047 section 5's 75 characters).
        #[test]
        fn each_word_but_the_last_holds_the_longest_whole_characters_it_can(
            value in "\\PC{1,120}",
        ) {
            // A word of n bytes is the opening, base64's four characters
            // for every three bytes begun, and the closing: RFC 2047
            // section 2 holds it to 75 characters.
            let word_of = |bytes: usize| OPENING.len() + 4 * bytes.div_ceil(3) + CLOSING.len();
            let written = encoded(&value);
            let words: Vec<&str> = written.split(' ').collect();
            let mut rest = value.as_str();
            for (at, word) in words.iter().enumerate() {
                let Some(inner) = word.strip_prefix(OPENING).and_then(|word| word.strip_suffix(CLOSING)) else {
                    // A plain value is written as itself, one word.
                    prop_assert_eq!(&*written, value.as_str());
                    return Ok(());
                };
                let bytes = atomos_cryptography::base64::decode(inner).expect("base64");
                let part = std::str::from_utf8(&bytes).expect("whole characters");
                prop_assert!(rest.starts_with(part));
                prop_assert!(word.len() <= 75);
                prop_assert_eq!(word.len(), word_of(part.len()));
                rest = &rest[part.len()..];
                if at + 1 < words.len() {
                    let next = rest.chars().next().expect("more after a word but the last");
                    prop_assert!(word_of(part.len() + next.len_utf8()) > 75);
                }
            }
            prop_assert!(rest.is_empty());
        }
    }
}
