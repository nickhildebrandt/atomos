// SPDX-License-Identifier: Apache-2.0

//! Base64 (RFC 4648 section 4), as OpenSSL writes and reads it: what OpenSSL
//! can do, OpenSSL does (Q-205). An encoding, not cryptography -- here
//! because a key, a MAC and a certificate travel in it, and this crate is
//! the one that links OpenSSL (decision 0074).
//!
//! Its URL- and file-safe alphabet without padding (RFC 4648 section 5, as
//! RFC 7515 section 2 writes every part of a JWS) is the same encoding with
//! two characters swapped and the padding left off: [`encode_url`] and
//! [`decode_url`] translate, and OpenSSL encodes and decodes.

/// Not base64 OpenSSL reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("not base64")]
pub struct Malformed;

/// `bytes` in standard base64, padded, on one line.
#[must_use]
pub fn encode(bytes: &[u8]) -> String {
    atomos_openssl::base64::encode_block(bytes)
}

/// The bytes `text` writes in standard base64, padded. OpenSSL's reader
/// takes white space and bits a writer leaves zero; a format that must not
/// takes it back through [`encode`] and compares.
///
/// # Errors
///
/// [`Malformed`], where OpenSSL reads no base64 in it.
pub fn decode(text: &str) -> Result<Vec<u8>, Malformed> {
    atomos_openssl::base64::decode_block(text).map_err(|_| Malformed)
}

/// The bytes `text` writes in standard base64, read exactly: padded, only
/// the alphabet of RFC 4648 section 4, no white space, and the bits the
/// padding leaves over zero -- the one text [`encode`] writes of the bytes,
/// so that no two texts are read as the same bytes: a format that names its
/// bytes by their text (a signature's property, a key's line, a hash of
/// Subresource Integrity, an OpenPGP armour's body) reads them so.
///
/// # Errors
///
/// [`Malformed`], for any other text.
pub fn decode_exact(text: &str) -> Result<Vec<u8>, Malformed> {
    let bytes = decode(text)?;
    if encode(&bytes) == text {
        Ok(bytes)
    } else {
        Err(Malformed)
    }
}

/// [`decode`], for a secret: the bytes in [`atomos_secret::Bytes`], and the copy
/// they were decoded into wiped.
///
/// # Errors
///
/// [`Malformed`], where OpenSSL reads no base64 in it.
pub fn decode_secret(text: &str) -> Result<atomos_secret::Bytes, Malformed> {
    Ok(atomos_secret::Bytes::from(decode(text)?))
}

/// `bytes` in base64url without padding (RFC 4648 section 5; RFC 7515
/// section 2's `BASE64URL`): standard base64 with `-` for `+`, `_` for `/`,
/// and no `=`.
#[must_use]
pub fn encode_url(bytes: &[u8]) -> String {
    encode(bytes)
        .chars()
        .filter(|character| *character != '=')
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
    if !text
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(Malformed);
    }
    let mut standard: String = text
        .chars()
        .map(|character| match character {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    match text.len() % 4 {
        0 => {}
        2 => standard.push_str("=="),
        3 => standard.push('='),
        _ => return Err(Malformed),
    }
    let bytes = decode(&standard)?;
    if encode_url(&bytes) == text {
        Ok(bytes)
    } else {
        Err(Malformed)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Malformed, decode, decode_exact, decode_secret, decode_url, encode, encode_url};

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
            assert_eq!(decode_exact(text).as_deref(), Ok(bytes));
        }
    }

    /// Technique: error guessing -- what OpenSSL's reader takes beyond the
    /// one form: a padding left off or doubled, white space, bits the
    /// padding leaves over that are not zero, a character outside the
    /// alphabet. Oracle: RFC 4648 sections 3.2, 3.3, 3.5 and 4.
    #[test]
    fn a_text_outside_the_one_form_is_refused_when_read_exactly() {
        for text in [
            "Zg", "Zg=", "Zg===", "Z===", "Zh==", "Zm9", "Zm 9v", "Zm9v\n", " Zm9v", "Zm9-",
            "Zm9v!A==", "Zm8=Zm8=",
        ] {
            assert_eq!(decode_exact(text), Err(Malformed), "{text:?}");
        }
        // The last two characters of the alphabet, at the end of a group.
        assert_eq!(
            decode_exact("+/+/").as_deref(),
            Ok(&[0xfb_u8, 0xff, 0xbf][..])
        );
    }

    #[test]
    fn what_is_no_base64_is_refused() {
        assert_eq!(decode("Zm9v!"), Err(Malformed));
        assert!(matches!(decode_secret("Zm9v!"), Err(Malformed)));
        assert_eq!(Malformed.to_string(), "not base64");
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

        /// Technique: property. Oracle: relation, the one text a writer
        /// writes reads back as its bytes.
        #[test]
        fn any_bytes_are_read_back_exactly_from_their_text(
            bytes in proptest::collection::vec(any::<u8>(), 0..96),
        ) {
            prop_assert_eq!(decode_exact(&encode(&bytes)), Ok(bytes));
        }

        /// Verifies: REQ-ACME-3. Technique: property. Oracle: relation.
        #[test]
        fn any_bytes_are_read_back_from_their_url_text(
            bytes in proptest::collection::vec(any::<u8>(), 0..96),
        ) {
            let text = encode_url(&bytes);
            prop_assert!(!text.contains(['=', '+', '/']));
            prop_assert_eq!(decode_url(&text), Ok(bytes));
        }
    }
}
