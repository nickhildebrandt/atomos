// SPDX-License-Identifier: Apache-2.0

//! Base64 as atomos-cryptography reads it (§7: every parser boundary;
//! archreview-r35 R35-9 (3)): standard base64, padded and unpadded, held to
//! the one writing RFC 4648 allows in front of OpenSSL's decoder in
//! atomos-openssl's binding. What reads is written again and must be the
//! text it was read from, padded and unpadded alike, and read as the same
//! bytes once more.
//!
//! Checksums: none.

use atomos_cryptography::base64;

/// One run: the bytes as a text handed over, where they are UTF-8.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(bytes) = base64::decode(text) {
        assert_eq!(
            base64::encode(&bytes),
            text,
            "a padded text reads only as written"
        );
        assert_eq!(
            base64::decode_unpadded(&base64::encode_unpadded(&bytes)).as_deref(),
            Ok(&bytes[..])
        );
    }
    if let Ok(bytes) = base64::decode_unpadded(text) {
        assert_eq!(
            base64::encode_unpadded(&bytes),
            text,
            "an unpadded text reads only as written"
        );
        assert_eq!(
            base64::decode(&base64::encode(&bytes)).as_deref(),
            Ok(&bytes[..])
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
