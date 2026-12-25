// SPDX-License-Identifier: Apache-2.0

//! A clear-signed message, as Debian's `InRelease` is one (RFC 9580, 7).
//!
//! What comes back is the text that was signed and nothing else: a file is
//! taken whole or not at all, so there is no unsigned line before the message
//! or after its signature for a caller to read by mistake.

use std::time::SystemTime;

use super::key::Keyring;
use super::signature::Kind;
use super::{Error, LARGEST_MESSAGE};

const BEGIN: &str = "-----BEGIN PGP SIGNED MESSAGE-----";
const SIGNATURE: &str = "-----BEGIN PGP SIGNATURE-----";

/// What a verified message said, and who said it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The text that was signed, each line ending in a line feed -- with the
    /// spaces and tabs at the ends of lines that the signature does not cover
    /// gone, so that nothing in it is unsigned.
    pub text: String,
    /// The fingerprints of the keys whose signatures held, in hex.
    pub signers: Vec<String>,
    /// When it was signed: the moment each signature that held says it was
    /// made, in seconds since 1970, in the order of `signers`.
    pub moments: Vec<u64>,
    /// When each signer's key stops signing, in seconds since 1970, in the
    /// order of `signers`: none for a key that does not end
    /// ([`super::Held::ends`]).
    pub ends: Vec<Option<u64>>,
}

/// Verify a clear-signed message against the keys an image trusts, as of
/// `now`.
///
/// Good when at least one of its signatures was made by a key in `keyring`
/// that may sign at `now`, and holds. A signature by a key the keyring does
/// not hold, or no longer trusts -- expired, revoked -- counts for nothing
/// either way, which is how one archive key hands over to the next. A
/// signature that names a key the keyring trusts and does **not** verify
/// refuses the whole message: that is what a forgery looks like.
///
/// # Errors
///
/// [`Error::Malformed`] for a message that is not one; [`Error::Forged`] for
/// a bad signature by a trusted key; [`Error::Unsigned`] when no signature
/// holds, with each signature and why.
pub fn verify(keyring: &Keyring, message: &[u8], now: SystemTime) -> Result<Verified, Error> {
    if message.len() > LARGEST_MESSAGE {
        return Err(Error::Malformed(format!(
            "a signed message of {} bytes, past the {LARGEST_MESSAGE} this reads",
            message.len()
        )));
    }
    let now = super::seconds(now)?;
    let text = std::str::from_utf8(message)
        .map_err(|_| Error::Malformed("a signed message that is not UTF-8".to_owned()))?;
    let Parts {
        signed,
        hashes,
        block,
    } = parts(text)?;

    let signatures = super::signatures(&block)?;
    // The digests the header names are the ones its signatures are made
    // with: a header that says otherwise is a message that was changed.
    for signature in &signatures {
        if let Some(hash) = signature.hash()
            && !hashes.is_empty()
            && !hashes.contains(&hash.word())
        {
            return Err(Error::Malformed(format!(
                "a signature made with {} under a header that names {}",
                hash.word(),
                hashes.join(", ")
            )));
        }
    }
    let canonical = signed.join("\r\n");
    let good = super::judged(
        keyring,
        &signatures,
        (Kind::Text, "a clear-signed message"),
        canonical.as_bytes(),
        now,
    )?;

    let mut text = signed.join("\n");
    if !text.is_empty() {
        text.push('\n');
    }
    Ok(Verified {
        text,
        signers: good.signers,
        moments: good.moments,
        ends: good.ends,
    })
}

/// A clear-signed message, taken apart.
struct Parts<'a> {
    /// The signed lines, unescaped, with their trailing spaces and tabs gone.
    signed: Vec<&'a str>,
    /// The digests the `Hash:` header names.
    hashes: Vec<&'a str>,
    /// The signature block, decoded.
    block: Vec<u8>,
}

/// The message's three parts: the signed lines, unescaped and with their
/// trailing spaces and tabs gone; the digests the `Hash:` header names; and
/// the signature block, decoded.
fn parts(text: &str) -> Result<Parts<'_>, Error> {
    let lines: Vec<&str> = text
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .collect();
    let mut at = 0;
    let line = |at: usize| lines.get(at).map(|line| line.trim_end_matches([' ', '\t']));

    if line(at) != Some(BEGIN) {
        return Err(Error::Malformed(
            "a file that does not start as a clear-signed message".to_owned(),
        ));
    }
    at += 1;

    let mut hashes = Vec::new();
    loop {
        match line(at) {
            None => {
                return Err(Error::Malformed(
                    "a signed message that ends in its headers".to_owned(),
                ));
            }
            Some("") => break,
            Some(header) => {
                let names = header.strip_prefix("Hash: ").ok_or_else(|| {
                    Error::Malformed(
                        "a header on a clear-signed message other than `Hash:`".to_owned(),
                    )
                })?;
                hashes.extend(names.split(',').map(str::trim));
            }
        }
        at += 1;
    }
    at += 1;

    let mut signed = Vec::new();
    loop {
        let Some(raw) = lines.get(at) else {
            return Err(Error::Malformed(
                "a signed message with no signature".to_owned(),
            ));
        };
        let trimmed = raw.trim_end_matches([' ', '\t']);
        at += 1;
        if trimmed == SIGNATURE {
            break;
        }
        // A line that starts with a dash is escaped, `- `, so that none of
        // the message can be taken for the armour around it.
        let unescaped = if let Some(rest) = trimmed.strip_prefix("- ") {
            rest
        } else if trimmed.starts_with('-') {
            return Err(Error::Malformed(
                "a line in a signed message that starts with a dash and is not escaped".to_owned(),
            ));
        } else {
            trimmed
        };
        signed.push(unescaped);
    }

    let (block, read) = super::armour::decoded(&lines[at..], "SIGNATURE")?;
    if lines[at + read..]
        .iter()
        .any(|line| !line.trim().is_empty())
    {
        return Err(Error::Malformed(
            "a signed message with more after its signature".to_owned(),
        ));
    }
    Ok(Parts {
        signed,
        hashes,
        block,
    })
}

#[cfg(test)]
mod tests {
    use super::parts;

    #[test]
    fn the_signed_text_is_unescaped_and_ends_where_the_signature_starts() {
        let message = "-----BEGIN PGP SIGNED MESSAGE-----\r\nHash: SHA256\n\nOrigin: Debian \n- -- dash\nlast\t\n-----BEGIN PGP SIGNATURE-----\n\nZm9v\n-----END PGP SIGNATURE-----\n\n";
        let read = parts(message).expect("a message");
        assert_eq!(read.signed, ["Origin: Debian", "-- dash", "last"]);
        assert_eq!(read.hashes, ["SHA256"]);
        assert_eq!(read.block, b"foo");
    }

    #[test]
    fn nothing_unsigned_may_come_before_or_after() {
        let signed = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\ntext\n-----BEGIN PGP SIGNATURE-----\n\nZm9v\n-----END PGP SIGNATURE-----\n";
        assert!(parts(signed).is_ok());
        for broken in [
            format!("Origin: Evil\n{signed}"),
            format!("{signed}Origin: Evil\n"),
            signed.replace("Hash: SHA256", "Charset: UTF-8"),
            signed.replace("\ntext\n", "\n-text\n"),
            signed.replace(
                "-----BEGIN PGP SIGNATURE-----",
                "-----BEGIN PGP MESSAGE-----",
            ),
            signed.replace("\n\ntext", "\ntext"),
        ] {
            assert!(parts(&broken).is_err(), "{broken:?}");
        }
    }
}
