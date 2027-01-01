// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bytes written as hexadecimal digits, and read back: the one codec of
//! atomos (decision 0053, as amended on 2026-12-27).
//!
//! - **Written** in lower case ([`encode`]), as every digest, key, machine
//!   identity and path atomos writes down is; in upper case
//!   ([`encode_upper`]) where a format names a thing so, an OpenPGP
//!   fingerprint as a key is published; and in upper case with a separator
//!   between each two bytes ([`encode_upper_separated`]) where a format
//!   writes a digest so, a certificate's fingerprint as browsers and devices
//!   show it (`AB:CD:..`).
//! - **Read strictly.** [`decode`] takes lower-case digits alone, so that a
//!   value atomos wrote has one spelling and a reader never holds two texts
//!   for one value; [`decode_either_case`] takes both cases where another's
//!   format allows both -- a URI's percent-encoding (RFC 3986 section 2.1),
//!   D-Bus's escapes and authentication data. Either reads into what the
//!   caller asks for: a [`Vec<u8>`] of any whole number of bytes, or an
//!   array of exactly its length, so a digest is read as `[u8; 32]` and
//!   nothing else.
//! - **Not it:** a byte inside a wider format stays that format's -- a
//!   hardware address (`52:54:00:..`) is written by its own type.
//!
//! A digest written and read back, and another's text read in either case:
//!
//! ```
//! let digest = [0x0a_u8; 32];
//! let written = atomos_hexadecimal::encode(digest);
//! let read: [u8; 32] = atomos_hexadecimal::decode(&written)?;
//! assert_eq!(read, digest);
//! assert_eq!(atomos_hexadecimal::decode_either_case::<Vec<u8>>("0A0b")?, [0x0a, 0x0b]);
//! # Ok::<(), atomos_hexadecimal::Malformed>(())
//! ```
//!
//! ## Why it is a crate of its own
//!
//! PID 1, the build and the desktop all write and read hexadecimal, and
//! §5 leaves no crate all of them may reach; §5d rule 28 puts such a
//! helper in a leaf named for what it holds. It took the place of the
//! `hex` crate, unmaintained since 2021, which read either case, so that
//! crates had wrapped a strict reading of their own around it.

#![forbid(unsafe_code)]

/// Which digits a reading takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Case {
    /// `0`-`9` and `a`-`f`: what atomos writes.
    Lower,
    /// Upper and lower case, where another's format allows both.
    Either,
}

atomos_error::error! {
    /// Why text is not the bytes it was read as.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Malformed {
        /// An odd number of digits: no whole number of bytes.
        #[error("{digits} hexadecimal digits are no whole number of bytes")]
        Odd {
            /// How many digits the text holds.
            digits: usize,
        },
        /// A whole number of bytes, but not as many as the reading asks for.
        #[error("{found} bytes in hexadecimal where {expected} are read")]
        Length {
            /// How many bytes the text holds.
            found: usize,
            /// How many the reading asks for.
            expected: usize,
        },
        /// A digit in upper case, where lower case alone is read.
        #[error("the character at byte {at} is a digit in upper case, where lower case alone is read")]
        UpperCase {
            /// Its offset in the text.
            at: usize,
        },
        /// A character that is no hexadecimal digit in either case.
        #[error("the character at byte {at} is no hexadecimal digit")]
        NotDigit {
            /// Its offset in the text.
            at: usize,
        },
    }
}

/// What a reading puts its bytes into: a [`Vec<u8>`] of any whole number
/// of bytes, or `[u8; N]` of exactly `N`.
pub trait Decoded: AsMut<[u8]> + Sized {
    /// `bytes` zeroes to read into, or the refusal of a length this kind
    /// cannot hold.
    ///
    /// # Errors
    ///
    /// [`Malformed::Length`] where the kind holds another length.
    fn zeroed(bytes: usize) -> Result<Self, Malformed>;
}

impl Decoded for Vec<u8> {
    fn zeroed(bytes: usize) -> Result<Self, Malformed> {
        Ok(vec![0; bytes])
    }
}

impl<const N: usize> Decoded for [u8; N] {
    fn zeroed(bytes: usize) -> Result<Self, Malformed> {
        if bytes == N {
            Ok([0; N])
        } else {
            Err(Malformed::Length {
                found: bytes,
                expected: N,
            })
        }
    }
}

/// `bytes` in lower-case hexadecimal, two digits a byte, high digit first.
#[must_use]
pub fn encode(bytes: impl AsRef<[u8]>) -> String {
    written(bytes.as_ref(), b'a')
}

/// `bytes` in upper-case hexadecimal, two digits a byte, high digit first:
/// for a format that names a thing so, as an OpenPGP fingerprint is.
#[must_use]
pub fn encode_upper(bytes: impl AsRef<[u8]>) -> String {
    written(bytes.as_ref(), b'A')
}

/// `bytes` in upper-case hexadecimal, two digits a byte, high digit first,
/// `separator` between each two bytes: for a format that writes a digest
/// so -- a certificate's fingerprint as browsers and devices show it
/// (`AB:CD:..`), an `NVMe` namespace's identifier in a UEFI device path's
/// text (`00-11-..`).
///
/// ```
/// let fingerprint = atomos_hexadecimal::encode_upper_separated([0x0a, 0xbc, 0xff], ':');
/// assert_eq!(fingerprint, "0A:BC:FF");
/// assert_eq!(atomos_hexadecimal::encode_upper_separated([], ':'), "");
/// ```
#[must_use]
pub fn encode_upper_separated(bytes: impl AsRef<[u8]>, separator: char) -> String {
    let bytes = bytes.as_ref();
    let mut text = String::with_capacity(bytes.len() * (2 + separator.len_utf8()));
    for (index, byte) in bytes.iter().enumerate() {
        if index > 0 {
            text.push(separator);
        }
        text.push(digit(byte >> 4, b'A'));
        text.push(digit(byte & 0x0f, b'A'));
    }
    text
}

/// The bytes `text` writes in lower-case hexadecimal: the one spelling
/// [`encode`] gives each value.
///
/// # Errors
///
/// [`Malformed::Odd`] for an odd number of digits, [`Malformed::Length`]
/// for an array of another length, and for the first character that is
/// not `0`-`9` or `a`-`f`, [`Malformed::UpperCase`] where it is `A`-`F` and
/// [`Malformed::NotDigit`] where it is no digit at all.
///
/// ```
/// let digest: [u8; 4] = atomos_hexadecimal::decode("00ff10ab")?;
/// assert_eq!(digest, [0x00, 0xff, 0x10, 0xab]);
/// assert_eq!(atomos_hexadecimal::encode(digest), "00ff10ab");
/// assert!(atomos_hexadecimal::decode::<Vec<u8>>("00FF").is_err());
/// assert_eq!(atomos_hexadecimal::decode_either_case("00FF"), Ok(vec![0x00, 0xff]));
/// # Ok::<(), atomos_hexadecimal::Malformed>(())
/// ```
pub fn decode<T: Decoded>(text: impl AsRef<[u8]>) -> Result<T, Malformed> {
    read(text.as_ref(), Case::Lower)
}

/// The bytes `text` writes in hexadecimal of either case, where another's
/// format allows both: a URI's percent-encoding (RFC 3986 section 2.1),
/// D-Bus's escapes and authentication data.
///
/// # Errors
///
/// [`Malformed::Odd`] for an odd number of digits, [`Malformed::Length`]
/// for an array of another length, and [`Malformed::NotDigit`] for the
/// first character that is no hexadecimal digit.
pub fn decode_either_case<T: Decoded>(text: impl AsRef<[u8]>) -> Result<T, Malformed> {
    read(text.as_ref(), Case::Either)
}

/// `bytes` written with `ten` as the digit for ten.
fn written(bytes: &[u8], ten: u8) -> String {
    let mut text = String::with_capacity(2 * bytes.len());
    for byte in bytes {
        text.push(digit(byte >> 4, ten));
        text.push(digit(byte & 0x0f, ten));
    }
    text
}

/// The digit of `nibble`, below sixteen, with `ten` as the digit for ten.
fn digit(nibble: u8, ten: u8) -> char {
    char::from(if nibble < 10 {
        b'0' + nibble
    } else {
        ten + (nibble - 10)
    })
}

/// The bytes `text` writes, its digits taken as `case` says.
fn read<T: Decoded>(text: &[u8], case: Case) -> Result<T, Malformed> {
    if text.len() % 2 == 1 {
        return Err(Malformed::Odd { digits: text.len() });
    }
    let mut decoded = T::zeroed(text.len() / 2)?;
    let (pairs, _) = text.as_chunks::<2>();
    for (index, (&[high, low], byte)) in pairs.iter().zip(decoded.as_mut()).enumerate() {
        let at = 2 * index;
        *byte = (value(high, at, case)? << 4) | value(low, at + 1, case)?;
    }
    Ok(decoded)
}

/// The value of the digit `digit`, at `at`, where `case` takes it.
fn value(digit: u8, at: usize, case: Case) -> Result<u8, Malformed> {
    match digit {
        b'0'..=b'9' => Ok(digit - b'0'),
        b'a'..=b'f' => Ok(digit - b'a' + 10),
        b'A'..=b'F' if case == Case::Either => Ok(digit - b'A' + 10),
        b'A'..=b'F' => Err(Malformed::UpperCase { at }),
        _ => Err(Malformed::NotDigit { at }),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        Malformed, decode, decode_either_case, encode, encode_upper, encode_upper_separated,
    };

    /// What the standard library writes for `bytes`: each byte formatted
    /// alternate-form, two digits after its `0x`.
    fn formatted(bytes: &[u8], upper: bool) -> String {
        bytes
            .iter()
            .map(|byte| {
                let text = if upper {
                    format!("{byte:#04X}")
                } else {
                    format!("{byte:#04x}")
                };
                text[2..].to_owned()
            })
            .collect()
    }

    /// What the standard library reads `text` as, pair by pair: `None` for
    /// an odd length or a pair that is not two digits `taken` takes.
    fn parsed(text: &str, taken: fn(char) -> bool) -> Option<Vec<u8>> {
        if text.len() % 2 == 1 || !text.chars().all(taken) {
            return None;
        }
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).ok())
            .collect()
    }

    fn lowercase_digit(character: char) -> bool {
        character.is_ascii_digit() || ('a'..='f').contains(&character)
    }

    #[test]
    fn every_byte_is_written_as_its_two_digits_high_first() {
        assert_eq!(encode([0x00, 0x09, 0x0a, 0x7f, 0x80, 0xff]), "00090a7f80ff");
        assert_eq!(
            encode_upper([0x00, 0x09, 0x0a, 0x7f, 0x80, 0xff]),
            "00090A7F80FF"
        );
        assert_eq!(encode([]), "");
        assert_eq!(encode(b"abc"), "616263");
    }

    #[test]
    fn a_separated_writing_puts_its_separator_between_bytes_alone() {
        assert_eq!(encode_upper_separated([0x00, 0x0a, 0xff], ':'), "00:0A:FF");
        assert_eq!(encode_upper_separated([0x7f], '-'), "7F");
        assert_eq!(encode_upper_separated([], ':'), "");
        // A separator of more than one byte in UTF-8 is written whole.
        assert_eq!(encode_upper_separated([0x01, 0x02], '\u{b7}'), "01\u{b7}02");
    }

    #[test]
    fn a_reading_into_an_array_takes_its_length_alone() {
        assert_eq!(decode::<[u8; 2]>("00ff"), Ok([0x00, 0xff]));
        assert_eq!(
            decode::<[u8; 2]>("00"),
            Err(Malformed::Length {
                found: 1,
                expected: 2
            })
        );
        assert_eq!(
            decode::<[u8; 2]>("00ff00"),
            Err(Malformed::Length {
                found: 3,
                expected: 2
            })
        );
        assert_eq!(decode::<[u8; 0]>(""), Ok([]));
        assert_eq!(decode::<Vec<u8>>(""), Ok(Vec::new()));
    }

    #[test]
    fn an_odd_number_of_digits_is_refused_before_any_digit_is_read() {
        assert_eq!(decode::<Vec<u8>>("abc"), Err(Malformed::Odd { digits: 3 }));
        assert_eq!(decode::<[u8; 1]>("g"), Err(Malformed::Odd { digits: 1 }));
        assert_eq!(
            decode_either_case::<Vec<u8>>("A"),
            Err(Malformed::Odd { digits: 1 })
        );
    }

    #[test]
    fn a_strict_reading_refuses_upper_case_at_its_place_and_either_case_takes_it() {
        assert_eq!(
            decode::<Vec<u8>>("00aB"),
            Err(Malformed::UpperCase { at: 3 })
        );
        assert_eq!(decode::<Vec<u8>>("Ab"), Err(Malformed::UpperCase { at: 0 }));
        assert_eq!(decode_either_case::<Vec<u8>>("00aB"), Ok(vec![0x00, 0xab]));
        assert_eq!(decode_either_case::<[u8; 1]>("Ff"), Ok([0xff]));
        // What is no digit in either case is said so by either reading.
        assert_eq!(decode::<Vec<u8>>("0g"), Err(Malformed::NotDigit { at: 1 }));
        assert_eq!(
            decode_either_case::<Vec<u8>>("0g"),
            Err(Malformed::NotDigit { at: 1 })
        );
        // Neither reading takes a sign, a space or a prefix, which the
        // standard library's own `from_str_radix` takes a `+` for.
        for text in ["+1", " 1", "0x", "1 "] {
            assert!(decode::<Vec<u8>>(text).is_err(), "{text:?}");
            assert!(decode_either_case::<Vec<u8>>(text).is_err(), "{text:?}");
        }
    }

    #[test]
    fn a_refusal_says_where_and_what() {
        assert_eq!(
            Malformed::Odd { digits: 3 }.to_string(),
            "3 hexadecimal digits are no whole number of bytes"
        );
        assert_eq!(
            Malformed::Length {
                found: 1,
                expected: 32
            }
            .to_string(),
            "1 bytes in hexadecimal where 32 are read"
        );
        assert_eq!(
            Malformed::UpperCase { at: 4 }.to_string(),
            "the character at byte 4 is a digit in upper case, where lower case alone is read"
        );
        assert_eq!(
            Malformed::NotDigit { at: 0 }.to_string(),
            "the character at byte 0 is no hexadecimal digit"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        #[test]
        fn what_is_written_is_what_the_standard_library_writes_and_reads_back(
            bytes in prop::collection::vec(any::<u8>(), 0..64),
        ) {
            let lower = encode(&bytes);
            prop_assert_eq!(&lower, &formatted(&bytes, false));
            let upper = encode_upper(&bytes);
            prop_assert_eq!(&upper, &formatted(&bytes, true));
            let separated: Vec<String> =
                bytes.iter().map(|byte| formatted(&[*byte], true)).collect();
            prop_assert_eq!(encode_upper_separated(&bytes, ':'), separated.join(":"));
            prop_assert_eq!(decode::<Vec<u8>>(&lower), Ok(bytes.clone()));
            prop_assert_eq!(decode_either_case::<Vec<u8>>(&upper), Ok(bytes.clone()));
            // The strict reading takes the upper-case text exactly where it
            // holds no letter.
            prop_assert_eq!(
                decode::<Vec<u8>>(&upper).is_ok(),
                upper.bytes().all(|byte| byte.is_ascii_digit())
            );
        }

        #[test]
        fn any_text_is_read_as_the_standard_library_reads_it_or_refused(
            text in "[0-9a-fA-F+ gx]{0,12}",
        ) {
            prop_assert_eq!(decode::<Vec<u8>>(&text).ok(), parsed(&text, lowercase_digit));
            prop_assert_eq!(
                decode_either_case::<Vec<u8>>(&text).ok(),
                parsed(&text, |character| character.is_ascii_hexdigit())
            );
            prop_assert_eq!(
                decode::<[u8; 3]>(&text).ok().map(Vec::from),
                parsed(&text, lowercase_digit).filter(|bytes| bytes.len() == 3)
            );
        }
    }
}
