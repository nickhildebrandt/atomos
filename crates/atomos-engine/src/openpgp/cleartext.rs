// SPDX-License-Identifier: Apache-2.0

//! A clear-signed message, as Debian's `InRelease` is one (RFC 9580, 7).
//!
//! What comes back is the text that was signed and nothing else: a file is
//! taken whole or not at all, so there is no unsigned line before the message
//! or after its signature for a caller to read by mistake.

use std::time::SystemTime;

use super::key::Keyring;
use super::packet::packets;
use super::signature::{Kind, Signature};
use super::{Error, LARGEST_MESSAGE};

const BEGIN: &str = "-----BEGIN PGP SIGNED MESSAGE-----";
const SIGNATURE: &str = "-----BEGIN PGP SIGNATURE-----";

/// The most signatures one message carries: Debian's carry three.
const MOST_SIGNATURES: usize = 16;

/// What a verified message said, and who said it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The text that was signed, each line ending in a line feed -- with the
    /// spaces and tabs at the ends of lines that the signature does not cover
    /// gone, so that nothing in it is unsigned.
    pub text: String,
    /// The fingerprints of the keys whose signatures held, in hex.
    pub signers: Vec<String>,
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
    let now = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .and_then(|since| u32::try_from(since.as_secs()).ok())
        .ok_or_else(|| Error::Malformed("a clock outside what OpenPGP can say".to_owned()))?;
    let text = std::str::from_utf8(message)
        .map_err(|_| Error::Malformed("a signed message that is not UTF-8".to_owned()))?;
    let Parts {
        signed,
        hashes,
        block,
    } = parts(text)?;

    let signatures: Vec<Signature> = packets(&block)?
        .into_iter()
        .map(|packet| {
            if packet.tag != 2 {
                return Err(Error::Malformed(format!(
                    "a packet of type {} where only signatures go",
                    packet.tag
                )));
            }
            Signature::read(packet.body)
        })
        .filter(|read| !matches!(read, Err(Error::Unsupported(_))))
        .collect::<Result<_, _>>()?;
    if signatures.is_empty() || signatures.len() > MOST_SIGNATURES {
        return Err(Error::Malformed(format!(
            "{} signatures, where one to {MOST_SIGNATURES} are read",
            signatures.len()
        )));
    }

    let canonical = signed.join("\r\n");
    let signers = keyring.signers(now);
    let mut good = Vec::new();
    let mut why = Vec::new();
    for signature in &signatures {
        if signature.kind != Kind::Text {
            return Err(Error::Malformed(
                "a signature on a clear-signed message that is not over text".to_owned(),
            ));
        }
        if let Some(hash) = signature.hash()
            && !hashes.is_empty()
            && !hashes.contains(&hash.name())
        {
            return Err(Error::Malformed(format!(
                "a signature made with {} under a header that names {}",
                hash.name(),
                hashes.join(", ")
            )));
        }
        let Some(key) = signers.iter().find(|key| key.named_by(signature)) else {
            why.push(format!(
                "{}: not a key the image trusts to sign now",
                issuer(signature)
            ));
            continue;
        };
        if signature.hash().is_none() {
            why.push(format!("{}: a digest too weak to count", issuer(signature)));
            continue;
        }
        if !signature.holds_at(now) || signature.created < key.created {
            why.push(format!(
                "{}: made at a time it cannot hold",
                issuer(signature)
            ));
            continue;
        }
        if !signature.made_by(&key.public, &[canonical.as_bytes()]) {
            return Err(Error::Forged(issuer(signature)));
        }
        good.push(hex(&key.fingerprint));
    }
    if good.is_empty() {
        return Err(Error::Unsigned(why.join("; ")));
    }

    let mut text = signed.join("\n");
    if !text.is_empty() {
        text.push('\n');
    }
    Ok(Verified {
        text,
        signers: good,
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

    let (block, read) = super::armor::decoded(&lines[at..], "SIGNATURE")?;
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

/// Who a signature says made it, in hex.
fn issuer(signature: &Signature) -> String {
    match (signature.issuer_fingerprint, signature.issuer_id) {
        (Some(fingerprint), _) => hex(&fingerprint),
        (None, Some(id)) => hex(&id),
        (None, None) => "a signature that does not say who made it".to_owned(),
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02X}");
        out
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
