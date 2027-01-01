// SPDX-License-Identifier: Apache-2.0

//! Base64 (RFC 4648 section 4), written by OpenSSL and read strictly: what
//! OpenSSL can do, OpenSSL does (Q-205), and what it reads is first held to
//! the one writing of the bytes RFC 4648 allows, so that every encoding of
//! atomos has one text per value. An encoding, not cryptography -- here
//! because a key, a MAC and a certificate travel in it, and this crate is
//! the one that links OpenSSL (decision 0074).
//!
//! OpenSSL's reader alone is wider than the RFC: it takes white space, more
//! padding than the last group holds (`QUJD====` reads as `41 42 43 00`), a
//! `=` followed by nothing but more of them anywhere in the last group, and
//! bits a writer leaves zero set (archreview-r35, Q2-3). In front of it,
//! [`decode`] refuses everything but the canonical text: characters of the
//! alphabet alone (section 3.3), padding only in the last two places of the
//! last group and only as much as it needs, and the bits the padding leaves
//! over zero (section 3.5). So a text decodes only where [`encode`] writes it
//! for what it decodes to, and no reader needs to write the bytes back and
//! compare.
//!
//! Its URL- and file-safe alphabet without padding (RFC 4648 section 5, as
//! RFC 7515 section 2 writes every part of a JWS) is the same encoding with
//! two characters swapped and the padding left off: [`encode_url`] and
//! [`decode_url`] translate, and the unpadded writer and reader do the rest.

atomos_error::error! {
    /// Not base64 as RFC 4648 writes it: a character outside its alphabet, a
    /// length no group of it has, padding where none belongs, or bits set that
    /// the writing leaves zero.
    #[error("not base64")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Malformed;
}

/// The padding character (RFC 4648 section 4).
const PAD: u8 = b'=';

/// How many characters a group has, the last padded or not.
const GROUP: usize = 4;

/// The value of an alphabet's character (RFC 4648 section 4, table 1), or
/// none where it is not one.
const fn value(character: u8) -> Option<u8> {
    match character {
        b'A'..=b'Z' => Some(character - b'A'),
        b'a'..=b'z' => Some(character - b'a' + 26),
        b'0'..=b'9' => Some(character - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// `bytes` in standard base64, padded, on one line.
#[must_use]
pub fn encode(bytes: &[u8]) -> String {
    atomos_openssl::base64::encode_block(bytes)
}

/// `bytes` in standard base64 without its padding (RFC 4648 section 3.2):
/// what a PHC string and an OpenSSH fingerprint write.
#[must_use]
pub fn encode_unpadded(bytes: &[u8]) -> String {
    let mut text = encode(bytes);
    text.truncate(text.trim_end_matches(char::from(PAD)).len());
    text
}

/// The bytes `text` writes in standard base64, padded, and written as
/// [`encode`] writes them: nothing else reads.
///
/// # Errors
///
/// [`Malformed`], where `text` is not the canonical base64 of any bytes.
pub fn decode(text: &str) -> Result<Vec<u8>, Malformed> {
    if !text.len().is_multiple_of(GROUP) {
        return Err(Malformed);
    }
    let unpadded = text.strip_suffix("==").or_else(|| text.strip_suffix('='));
    canonical(unpadded.unwrap_or(text))?;
    atomos_openssl::base64::decode_block(text).map_err(|_| Malformed)
}

/// The bytes `text` writes in standard base64 without its padding, and
/// written as [`encode_unpadded`] writes them: nothing else reads.
///
/// # Errors
///
/// [`Malformed`], where `text` is not the canonical unpadded base64 of any
/// bytes.
pub fn decode_unpadded(text: &str) -> Result<Vec<u8>, Malformed> {
    canonical(text)?;
    let padding = (GROUP - text.len() % GROUP) % GROUP;
    let padded = format!("{text}{}", char::from(PAD).to_string().repeat(padding));
    atomos_openssl::base64::decode_block(&padded).map_err(|_| Malformed)
}

/// [`decode`], for a secret: the bytes in [`atomos_secret::Bytes`], and the copy
/// they were decoded into wiped.
///
/// # Errors
///
/// [`Malformed`], as [`decode`].
pub fn decode_secret(text: &str) -> Result<atomos_secret::Bytes, Malformed> {
    Ok(atomos_secret::Bytes::from(decode(text)?))
}

/// `bytes` in base64url without padding (RFC 4648 section 5; RFC 7515
/// section 2's `BASE64URL`): standard base64 with `-` for `+`, `_` for `/`,
/// and no `=`.
#[must_use]
pub fn encode_url(bytes: &[u8]) -> String {
    encode_unpadded(bytes)
        .chars()
        .map(|character| match character {
            '+' => '-',
            '/' => '_',
            other => other,
        })
        .collect()
}

/// The bytes `text` writes in base64url without padding, read strictly:
/// only the alphabet of RFC 4648 section 5, no padding, no white space, and
/// the bits a writer leaves zero zero -- the one text [`encode_url`] writes
/// of the bytes, so that no two texts are read as the same bytes (a JWS's
/// parts are compared as they were sent, RFC 7515 section 5.2).
///
/// # Errors
///
/// [`Malformed`], for any other text.
pub fn decode_url(text: &str) -> Result<Vec<u8>, Malformed> {
    // The standard alphabet's two characters are no part of this one: a
    // text that holds them is refused before they are translated into.
    if text.contains(['+', '/']) {
        return Err(Malformed);
    }
    let standard: String = text
        .chars()
        .map(|character| match character {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    decode_unpadded(&standard)
}

/// Whether `characters`, base64 with its padding taken off, is the one
/// writing of its bytes: the alphabet's characters alone, a length some
/// bytes are written in -- a last group of two, three or four characters --
/// and the bits of the last character the bytes do not fill zero (RFC 4648
/// section 3.5).
fn canonical(characters: &str) -> Result<(), Malformed> {
    let values: Vec<u8> = characters
        .bytes()
        .map(value)
        .collect::<Option<_>>()
        .ok_or(Malformed)?;
    // A last group of two characters writes one byte, and leaves four bits
    // of its second over; one of three writes two, and leaves two over.
    let unused = match values.len() % GROUP {
        0 => return Ok(()),
        2 => 0b1111,
        3 => 0b11,
        _ => return Err(Malformed),
    };
    match values.last() {
        Some(last) if last & unused == 0 => Ok(()),
        _ => Err(Malformed),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};

    use super::{
        Malformed, decode, decode_secret, decode_unpadded, decode_url, encode, encode_unpadded,
        encode_url,
    };

    /// Verifies: the writer and the reader agree with RFC 4648's own
    /// examples, padded and unpadded. Technique: specification-based.
    /// Oracle: RFC 4648 section 10.
    #[test]
    fn rfc_4648_s_examples_are_written_and_read_back() {
        for (bytes, text) in [
            (&b""[..], ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(encode(bytes), text);
            assert_eq!(decode(text).as_deref(), Ok(bytes));
            let unpadded = text.trim_end_matches('=');
            assert_eq!(encode_unpadded(bytes), unpadded);
            assert_eq!(decode_unpadded(unpadded).as_deref(), Ok(bytes));
        }
    }

    /// Verifies: every way a text departs from the canonical writing is
    /// refused, each the class archreview-r35 (Q2-3) found OpenSSL's reader
    /// to take. Technique: equivalence partitioning, one input per class
    /// of departure. Oracle: RFC 4648 sections 3.3 (no character outside
    /// the alphabet), 3.5 (pad bits zero) and 4 (padding only to fill the
    /// last group).
    #[test]
    fn every_departure_from_the_canonical_writing_is_refused() {
        for text in [
            // More padding than the last group holds: OpenSSL reads
            // `41 42 43 00`.
            "QUJD====",
            // Three of four characters padding.
            "Q===",
            // A group of one character.
            "QUJDR===",
            // Padding in the middle.
            "Zg==Zm8=",
            "Z=g=",
            // A length no group has.
            "Zm9",
            "Zm9vY",
            // Pad bits set: `Zh==` and `Zm9=` write `f` and `fo` again.
            "Zh==",
            "Zm9=",
            // Characters outside the alphabet: white space, the URL
            // alphabet's, a line break, nothing printable.
            " Zm9v",
            "Zm9v ",
            "Zm9v\nYmFy",
            "Zm-_",
            "Zm9v!",
            "Zm9\u{0}",
        ] {
            assert_eq!(decode(text), Err(Malformed), "{text:?}");
        }
        for text in ["Zh", "Zm9", "Q", "Zg==", "Zm9v YmFy", "QUJDR"] {
            assert_eq!(decode_unpadded(text), Err(Malformed), "{text:?}");
        }
        assert!(matches!(decode_secret("Zm9v!"), Err(Malformed)));
        assert_eq!(Malformed.to_string(), "not base64");
    }

    /// Verifies: the last character's every value is read only where its
    /// unused bits are zero -- four values of 64 after one byte, sixteen
    /// after two. Technique: boundary value analysis over the whole last
    /// character. Oracle: RFC 4648 section 3.5 -- exactly 64 / 16 and 64 / 4
    /// of the alphabet write a byte's last bits.
    #[test]
    fn the_last_character_reads_only_with_its_unused_bits_zero() {
        let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let read = |prefix: &str, suffix: &str| {
            alphabet
                .chars()
                .filter(|last| decode(&format!("{prefix}{last}{suffix}")).is_ok())
                .count()
        };
        assert_eq!(read("Z", "=="), 4);
        assert_eq!(read("Zm", "="), 16);
        assert_eq!(read("Zm9", ""), 64);
    }

    #[test]
    fn a_secret_is_read_into_its_box() {
        let read = decode_secret("Zm9vYmFy").expect("base64");
        assert_eq!(read.expose_secret(), b"foobar");
    }

    /// Verifies: REQ-ACME-3. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn rfc_7515_s_examples_are_written_and_read_back_in_the_url_alphabet() {
        // RFC 7515 appendix C's octets, and A.1's protected header.
        for (bytes, text) in [
            (&[3_u8, 236, 255, 224, 193][..], "A-z_4ME"),
            (b"", ""),
            (b"f", "Zg"),
            (b"fo", "Zm8"),
            (
                b"{\"typ\":\"JWT\",\r\n \"alg\":\"HS256\"}",
                "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9",
            ),
        ] {
            assert_eq!(encode_url(bytes), text);
            assert_eq!(decode_url(text).as_deref(), Ok(bytes));
        }
    }

    /// Verifies: REQ-ACME-3. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_text_outside_the_url_alphabet_or_its_one_form_is_refused() {
        for text in [
            "Zg==", "Zm8=", "A+z/4ME", "Zm 8", "Zm8\n", "Z", "Zh", "Zm9", "A-z_4MF",
        ] {
            assert_eq!(decode_url(text), Err(Malformed), "{text}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-ACME-3. Technique: property. Oracle: relation.
        #[test]
        fn any_bytes_are_read_back_from_their_url_text(
            bytes in proptest::collection::vec(any::<u8>(), 0..96),
        ) {
            let text = encode_url(&bytes);
            prop_assert!(!text.contains(['=', '+', '/']));
            prop_assert_eq!(decode_url(&text), Ok(bytes));
        }

        /// Verifies: what is written reads as the bytes it was written
        /// from, padded and unpadded. Technique: property (round trip).
        /// Oracle: the identity.
        #[test]
        fn what_is_written_reads_as_its_bytes(
            bytes in proptest::collection::vec(any::<u8>(), 0..96),
        ) {
            prop_assert_eq!(decode(&encode(&bytes)), Ok(bytes.clone()));
            prop_assert_eq!(decode_unpadded(&encode_unpadded(&bytes)), Ok(bytes));
        }

        /// Verifies: a text reads only where it is the one writing of what
        /// it reads as. Technique: property (canonical round trip) over
        /// texts of the alphabet, padding and a stranger. Oracle: RFC 4648
        /// section 3.5 -- decoding then encoding gives the input.
        #[test]
        fn a_text_that_reads_is_the_writing_of_what_it_reads_as(
            text in "[A-Za-z0-9+/=\\- ]{0,24}",
        ) {
            if let Ok(bytes) = decode(&text) {
                prop_assert_eq!(encode(&bytes), text.clone());
            }
            if let Ok(bytes) = decode_unpadded(&text) {
                prop_assert_eq!(encode_unpadded(&bytes), text);
            }
        }
    }
}
