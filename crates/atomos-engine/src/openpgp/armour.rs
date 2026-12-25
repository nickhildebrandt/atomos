// SPDX-License-Identifier: Apache-2.0

//! ASCII armour: base64 between two lines, and the checksum after it.
//!
//! Strict where being strict costs nothing: the alphabet, the padding and the
//! bits padding leaves over are exactly what an encoder writes, and anything
//! else is refused rather than guessed at. The CRC-24 line is read and not
//! held against the body: RFC 9580 (6.1) says a mismatch must not be a
//! reason to refuse, because the signature is what says the bytes are the
//! bytes, and a checksum that could refuse them would only be a second,
//! weaker opinion.

use super::Error;

/// The text between `-----BEGIN PGP <kind>-----` and `-----END PGP <kind>-----`,
/// decoded. `lines` starts at the line after the opening one; the answer is
/// the bytes, and how many lines were read, the closing one included.
pub(super) fn decoded(lines: &[&str], kind: &str) -> Result<(Vec<u8>, usize), Error> {
    let end = format!("-----END PGP {kind}-----");
    let mut at = 0;

    // Armour headers, `Name: value`, up to a blank line. What they say is not
    // read: none of them is signed, and nothing here may depend on what is not.
    while let Some(line) = lines.get(at) {
        let line = line.trim_end_matches([' ', '\t', '\r']);
        at += 1;
        if line.is_empty() {
            break;
        }
        let header = line.split_once(": ").is_some_and(|(name, _)| {
            !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
        if !header {
            return Err(Error::Malformed(format!(
                "a {kind} with a line where its headers are that is not a header"
            )));
        }
    }

    let mut body = String::new();
    let mut checksum = false;
    loop {
        let Some(line) = lines.get(at) else {
            return Err(Error::Malformed(format!("a {kind} that does not end")));
        };
        let line = line.trim_end_matches([' ', '\t', '\r']);
        at += 1;
        if line == end {
            break;
        }
        if checksum {
            return Err(Error::Malformed(format!(
                "a {kind} with more after its checksum than its end"
            )));
        }
        if let Some(sum) = line.strip_prefix('=')
            && sum.len() == 4
        {
            // The checksum's own encoding is held to the alphabet, its value
            // to nothing (above).
            base64(sum)?;
            checksum = true;
            continue;
        }
        body.push_str(line);
    }
    Ok((base64(&body)?, at))
}

/// Standard base64, padded, written as an encoder writes it: no character
/// outside the alphabet, no more padding than the last group needs, and the
/// bits the padding leaves over zero (RFC 4648, sections 3.5 and 4). The
/// cryptography's reader takes more -- white space, padding past the last
/// group, bits the writing leaves zero set -- so what it reads is written
/// back and compared, as its documentation prescribes.
fn base64(text: &str) -> Result<Vec<u8>, Error> {
    atomos_cryptography::base64::decode(text)
        .ok()
        .filter(|bytes| atomos_cryptography::base64::encode(bytes) == text)
        .ok_or_else(|| Error::Malformed("base64 that is not as an encoder writes it".to_owned()))
}

#[cfg(test)]
mod tests {
    use super::{base64, decoded};

    #[test]
    fn base64_is_the_alphabet_and_nothing_else() {
        assert_eq!(base64("").expect("empty"), b"");
        assert_eq!(base64("Zg==").expect("one"), b"f");
        assert_eq!(base64("Zm8=").expect("two"), b"fo");
        assert_eq!(base64("Zm9v").expect("three"), b"foo");
        assert_eq!(base64("+/+/").expect("the last two"), [0xfb, 0xff, 0xbf]);
        for refused in ["Zg=", "Zg===", "Z===", "Zh==", "Zm9v!A==", "Zm9-", "Zm 9"] {
            assert!(base64(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn armour_has_headers_a_body_a_checksum_and_an_end() {
        let lines = [
            "Version: GnuPG",
            "Comment: anything",
            "",
            "Zm9v",
            "YmFy",
            "=AAAA",
            "-----END PGP SIGNATURE-----",
            "after",
        ];
        let (bytes, read) = decoded(&lines, "SIGNATURE").expect("armour");
        assert_eq!(bytes, b"foobar");
        assert_eq!(read, 7, "up to and with the end");

        // No headers at all is a blank line first.
        let (bytes, _) =
            decoded(&["", "Zm9v", "-----END PGP SIGNATURE-----"], "SIGNATURE").expect("no headers");
        assert_eq!(bytes, b"foo");

        for broken in [
            &["not a header", "", "Zm9v", "-----END PGP SIGNATURE-----"][..],
            &["", "Zm9v"][..],
            &["", "Zm9v", "=AAAA", "Zm9v", "-----END PGP SIGNATURE-----"][..],
            &["", "Zm9v", "=A!AA", "-----END PGP SIGNATURE-----"][..],
            &["", "Zm9v", "-----END PGP MESSAGE-----"][..],
        ] {
            assert!(decoded(broken, "SIGNATURE").is_err(), "{broken:?}");
        }
    }
}
