// SPDX-License-Identifier: Apache-2.0

//! Base64 as atomos-cryptography reads it (§7: every parser boundary;
//! archreview-r35 R35-9 (3)): standard base64, padded and unpadded, held to
//! the one writing RFC 4648 allows in front of OpenSSL's decoder in
//! atomos-openssl's binding. What reads is written again and must be the
//! text it was read from, padded and unpadded alike, and read as the same
//! bytes once more.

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

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("decode_base64: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
