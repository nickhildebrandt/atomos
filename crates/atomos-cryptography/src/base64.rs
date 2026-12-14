// SPDX-License-Identifier: Apache-2.0

//! Base64 (RFC 4648 section 4), as OpenSSL writes and reads it: what OpenSSL
//! can do, OpenSSL does (Q-205). An encoding, not cryptography -- here
//! because a key, a MAC and a certificate travel in it, and this crate is
//! the one that links OpenSSL (decision 0074).

use crate::secret;

/// Not base64 OpenSSL reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("not base64")]
pub struct Malformed;

/// `bytes` in standard base64, padded, on one line.
#[must_use]
pub fn encode(bytes: &[u8]) -> String {
    openssl::base64::encode_block(bytes)
}

/// The bytes `text` writes in standard base64, padded. OpenSSL's reader
/// takes white space and bits a writer leaves zero; a format that must not
/// takes it back through [`encode`] and compares.
///
/// # Errors
///
/// [`Malformed`], where OpenSSL reads no base64 in it.
pub fn decode(text: &str) -> Result<Vec<u8>, Malformed> {
    openssl::base64::decode_block(text).map_err(|_| Malformed)
}

/// [`decode`], for a secret: the bytes in [`secret::Bytes`], and the copy
/// they were decoded into wiped.
///
/// # Errors
///
/// [`Malformed`], where OpenSSL reads no base64 in it.
pub fn decode_secret(text: &str) -> Result<secret::Bytes, Malformed> {
    let decoded = secrecy::zeroize::Zeroizing::new(decode(text)?);
    Ok(secret::bytes(&decoded))
}

#[cfg(test)]
mod tests {
    use secrecy::ExposeSecret as _;

    use super::{Malformed, decode, decode_secret, encode};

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
        }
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
}
