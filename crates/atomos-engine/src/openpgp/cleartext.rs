// SPDX-License-Identifier: Apache-2.0

//! A clear-signed message, as Debian's `InRelease` is one (RFC 9580, 7).
//!
//! What comes back is the text that was signed and nothing else: a file is
//! taken whole or not at all, so there is no unsigned line before the message
//! or after its signature for a caller to read by mistake.

use std::time::SystemTime;

use super::key::Keyring;
use super::signature::Kind;
use super::{Error, Judging, LARGEST_MESSAGE};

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
        return Err(Error::bound(format!(
            "a signed message of {} bytes, past the {LARGEST_MESSAGE} this reads",
            message.len()
        )));
    }
    let now = super::seconds(now)?;
    let text = std::str::from_utf8(message)
        .map_err(|_| Error::armour("a signed message that is not UTF-8".to_owned()))?;
    let Parts { signed, block } = parts(text)?;

    // A conformant `Hash:` header is ignored: each signature is checked by
    // the digest it says it was made with (RFC 9580, 6.2.2.3), and what the
    // header says signs nothing.
    let signatures = super::signatures(&block)?;
    let mut judging = Judging::new(
        keyring,
        signatures,
        (Kind::Text, "a clear-signed message"),
        now,
    )?;
    // The canonical text, its lines joined by CRLF, fed line by line.
    for (at, line) in signed.iter().enumerate() {
        if at > 0 {
            judging.update(b"\r\n")?;
        }
        judging.update(line.as_bytes())?;
    }
    let good = judging.verdict()?;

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

/// The names of the hash algorithms as the registry writes them (RFC 9580,
/// 9.5): what a `Hash:` header may list, and nothing else.
const HASH_NAMES: [&str; 9] = [
    "MD5",
    "SHA1",
    "RIPEMD160",
    "SHA256",
    "SHA384",
    "SHA512",
    "SHA224",
    "SHA3-256",
    "SHA3-512",
];

/// A clear-signed message, taken apart.
struct Parts<'a> {
    /// The signed lines, unescaped, with their trailing spaces and tabs gone.
    signed: Vec<&'a str>,
    /// The signature block, decoded.
    block: Vec<u8>,
}

/// The message's two parts, its headers held to their form: the signed
/// lines, unescaped and with their trailing spaces and tabs gone, and the
/// signature block, decoded.
fn parts(text: &str) -> Result<Parts<'_>, Error> {
    let lines: Vec<&str> = text
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .collect();
    let mut at = 0;
    let line = |at: usize| lines.get(at).map(|line| line.trim_end_matches([' ', '\t']));

    if line(at) != Some(BEGIN) {
        return Err(Error::armour(
            "a file that does not start as a clear-signed message".to_owned(),
        ));
    }
    at += 1;

    loop {
        match line(at) {
            None => {
                return Err(Error::armour(
                    "a signed message that ends in its headers".to_owned(),
                ));
            }
            Some("") => break,
            Some(header) => {
                let names = header
                    .strip_prefix("Hash: ")
                    .or((header == "Hash:").then_some(""));
                let names = names.ok_or_else(|| {
                    Error::header(
                        "a header on a clear-signed message other than `Hash:`".to_owned(),
                    )
                })?;
                // A header that holds anything but a list of the registry's
                // names is no conformant one, and the message is declined
                // (RFC 9580, 6.2.2.3).
                if let Some(name) = names
                    .split(',')
                    .map(|name| name.trim_matches([' ', '\t']))
                    .find(|name| !HASH_NAMES.contains(name))
                {
                    return Err(Error::header(format!(
                        "a `Hash:` header that lists {name:?}, the name of no hash algorithm"
                    )));
                }
            }
        }
        at += 1;
    }
    at += 1;

    let mut signed = Vec::new();
    loop {
        let Some(raw) = lines.get(at) else {
            return Err(Error::armour(
                "a signed message with no signature".to_owned(),
            ));
        };
        let trimmed = raw.trim_end_matches([' ', '\t']);
        at += 1;
        if trimmed == SIGNATURE {
            break;
        }
        // A line that starts with a dash is escaped, `- `, so that none of
        // the message can be taken for the armour around it, and any other
        // line may be (RFC 9580, 7.2). The prefix is taken off before the
        // spaces and tabs at the line's end, so that an escaped empty line,
        // `- `, is the empty line it stands for.
        let unescaped = if let Some(rest) = raw.strip_prefix("- ") {
            rest.trim_end_matches([' ', '\t'])
        } else if trimmed.starts_with('-') {
            return Err(Error::armour(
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
        return Err(Error::armour(
            "a signed message with more after its signature".to_owned(),
        ));
    }
    Ok(Parts { signed, block })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::parts;

    /// A clear-signed message of `lines`, its signature block `foo`.
    fn message(lines: &[String]) -> String {
        let mut text = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n".to_owned();
        for line in lines {
            text.push_str(line);
            text.push('\n');
        }
        text + "-----BEGIN PGP SIGNATURE-----\n\nZm9v\n-----END PGP SIGNATURE-----\n"
    }

    /// Verifies: REQ-SIGN-18. Technique: boundary -- the shortest escape.
    /// Oracle: specification (RFC 9580, 7.2).
    ///
    /// An escaped empty line is the empty line, its prefix taken off
    /// before the line's end is.
    #[test]
    fn an_escaped_empty_line_is_the_empty_line() {
        let text = message(&["- ".to_owned(), "- \t ".to_owned(), "- - ".to_owned()]);
        let read = parts(&text).expect("a message");
        assert_eq!(read.signed, ["", "", "-"]);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-SIGN-18. Technique: property. Oracle: the RFC's
        /// reversal, the identity (RFC 9580, 7.2).
        ///
        /// Any line may be dash-escaped: escaping any of a message's lines,
        /// then reading it, gives the lines as they were.
        #[test]
        fn escaping_then_reading_is_the_identity(
            lines in prop::collection::vec("[ -~]{0,12}", 0..6),
            chosen in any::<u8>(),
        ) {
            // The lines as a signer has them: one that starts with a dash
            // must be escaped, and the spaces and tabs at their ends are
            // none of the text.
            let lines: Vec<String> = lines
                .into_iter()
                .map(|line| line.trim_end_matches([' ', '\t']).to_owned())
                .collect();
            let escaped = |chosen: u8| -> Vec<String> {
                lines
                    .iter()
                    .enumerate()
                    .map(|(index, line)| {
                        if line.starts_with('-') || chosen & (1 << index) != 0 {
                            format!("- {line}")
                        } else {
                            line.clone()
                        }
                    })
                    .collect()
            };
            let plain = message(&escaped(0));
            let some = message(&escaped(chosen));
            let read = parts(&some).expect("a message");
            prop_assert_eq!(&read.signed, &parts(&plain).expect("a message").signed);
            prop_assert_eq!(read.signed, lines.iter().map(String::as_str).collect::<Vec<_>>());
        }
    }

    /// Verifies: REQ-SIGN-18. Technique: syntax. Oracle: specification.
    #[test]
    fn the_signed_text_is_unescaped_and_ends_where_the_signature_starts() {
        let message = "-----BEGIN PGP SIGNED MESSAGE-----\r\nHash: SHA256\n\nOrigin: Debian \n- -- dash\nlast\t\n-----BEGIN PGP SIGNATURE-----\n\nZm9v\n-----END PGP SIGNATURE-----\n\n";
        let read = parts(message).expect("a message");
        assert_eq!(read.signed, ["Origin: Debian", "-- dash", "last"]);
        assert_eq!(read.block, b"foo");
    }

    /// Verifies: REQ-SIGN-18. Technique: syntax. Oracle: specification.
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
