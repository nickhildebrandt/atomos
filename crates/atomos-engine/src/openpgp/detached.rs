// SPDX-License-Identifier: Apache-2.0

//! A detached signature (RFC 9580, 5.2.1): the file as it is, and beside it
//! a signature over its bytes, armoured -- what Rust's release manifests
//! carry (Q-212), and Debian's `Release.gpg` beside its `Release` -- or
//! binary, as freedesktop.org's release tarballs carry it beside them.
//!
//! The file is not changed or taken apart here: its bytes are signed as
//! they are, with no lines to canonicalise and nothing in it to read, so
//! what a caller reads after a good verdict is exactly what was signed. Nor
//! is it bounded here -- what reads it bounds it ([`crate::release`]) --,
//! so that a release's tarball is checked as a manifest is (the recipes of
//! the base line, decision 0300). It is fed in its parts as it comes
//! ([`DetachedVerifier`]), each signature's digest taking them where they
//! lie and its trailer after them, so a check holds nothing of the file: a
//! file in memory is held once, by its caller, and one decompressed as it
//! is read is never held whole (roadmap M4.158). The signature, which is
//! parsed, is bounded.

use std::io;
use std::time::SystemTime;

use super::key::Keyring;
use super::signature::Kind;
use super::{Error, Judging, LARGEST_MESSAGE};

const SIGNATURE: &str = "-----BEGIN PGP SIGNATURE-----";

/// Who signed, and when: what a signature that holds says besides that it
/// holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// The fingerprints of the keys whose signatures held, in hex.
    pub signers: Vec<String>,
    /// When it was signed: the moment each signature that held says it was
    /// made, in seconds since 1970, in the order of `signers` -- a release's
    /// own moment where its project signed it (`crate::release`).
    pub moments: Vec<u64>,
    /// When each signer's key stops signing, in seconds since 1970, in the
    /// order of `signers`, as the key file says it at the moment of the
    /// check -- a renewed certificate moves it -- or, for a key that signs no
    /// more by then, as it said when the signature was made: a subkey when
    /// its own binding or its primary's self-signature ends it, whichever
    /// comes first, a pinned primary when its newest self-signature says,
    /// though that signature has ended; none for a key that does not end.
    pub ends: Vec<Option<u64>>,
}

/// Verify `signature`, armoured or binary, over `data`, against the keys an image
/// trusts, as of `now`: the fingerprints of the keys whose signatures hold,
/// and when it was signed. [`DetachedVerifier`] fed `data` in one part.
///
/// # Errors
///
/// As [`DetachedVerifier::new`] and [`DetachedVerifier::finish`].
pub fn verify_detached(
    keyring: &Keyring,
    data: &[u8],
    signature: &[u8],
    now: SystemTime,
) -> Result<Held, Error> {
    let mut verifier = DetachedVerifier::new(keyring, signature, now)?;
    verifier.update(data)?;
    verifier.finish()
}

/// A detached signature's check over a file fed in its parts as it is
/// read -- from memory, or decompressed (`io::Write`) -- holding none of it.
///
/// The rule is the clear-signed message's: good when one of its signatures
/// was made by a key in the keyring that may sign at the moment given, and
/// holds; a signature by a key it does not hold counts for nothing; one
/// that names a trusted key and does not verify refuses the file. Nothing
/// of the verdict is known before [`DetachedVerifier::finish`]: what was
/// fed is trusted by nobody until then.
#[derive(Debug)]
pub struct DetachedVerifier<'k> {
    judging: Judging<'k>,
}

impl<'k> DetachedVerifier<'k> {
    /// The check of `signature`, armoured or binary, against the keys of
    /// `keyring` that may sign at `now`, before a byte of the file is fed.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] for a signature that is not one, or one larger
    /// than this reads, or one that is not over a file's bytes;
    /// [`Error::Forged`] for one by a trusted key that cannot be good, with
    /// a critical field this does not understand; [`Error::Uncomputed`]
    /// where OpenSSL would not set up a digest.
    pub fn new(keyring: &'k Keyring, signature: &[u8], now: SystemTime) -> Result<Self, Error> {
        if signature.len() > LARGEST_MESSAGE {
            return Err(Error::bound(format!(
                "a signature past the {LARGEST_MESSAGE} bytes this reads"
            )));
        }
        let now = super::seconds(now)?;
        let block = if binary(signature) {
            signature.to_vec()
        } else {
            armoured(signature)?
        };
        let signatures = super::signatures(&block)?;
        Ok(Self {
            judging: Judging::new(keyring, signatures, (Kind::Binary, "a file"), now)?,
        })
    }

    /// The file's next `bytes`, after what was fed before.
    ///
    /// # Errors
    ///
    /// [`Error::Uncomputed`] where OpenSSL refused them.
    pub fn update(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.judging.update(bytes)
    }

    /// Who signed all that was fed, and when ([`Held`]).
    ///
    /// # Errors
    ///
    /// [`Error::Forged`] for a bad signature by a trusted key;
    /// [`Error::Unsigned`] when no signature holds, with each and why;
    /// [`Error::Uncomputed`] where OpenSSL would not finish a digest.
    pub fn finish(self) -> Result<Held, Error> {
        self.judging.verdict()
    }
}

impl io::Write for DetachedVerifier<'_> {
    /// Every byte taken: a check is never full, and refuses only what
    /// OpenSSL would not digest.
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.update(bytes).map_err(io::Error::other)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Whether `signature` is binary: its first byte a packet's tag, whose high
/// bit is always set (RFC 9580, 4.2), where armour's first byte is text.
fn binary(signature: &[u8]) -> bool {
    signature.first().is_some_and(|first| first & 0x80 != 0)
}

/// The signature block of an armoured detached signature, decoded: the
/// armour alone, with nothing before it or after it but blank lines.
fn armoured(signature: &[u8]) -> Result<Vec<u8>, Error> {
    let text = std::str::from_utf8(signature)
        .map_err(|_| Error::armour("a signature that is not armoured text".to_owned()))?;
    let lines: Vec<&str> = text
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .collect();
    let start = lines
        .iter()
        .position(|line| !line.trim().is_empty())
        .filter(|at| lines[*at].trim_end() == SIGNATURE)
        .ok_or_else(|| {
            Error::armour("a file that does not start as an armoured signature".to_owned())
        })?;
    let (block, read) = super::armour::decoded(&lines[start + 1..], "SIGNATURE")?;
    if lines[start + 1 + read..]
        .iter()
        .any(|line| !line.trim().is_empty())
    {
        return Err(Error::armour("a signature with more after it".to_owned()));
    }
    Ok(block)
}

#[cfg(test)]
mod tests {
    use super::{armoured, binary};

    /// Verifies: REQ-SIGN-21. Technique: syntax. Oracle: specification.
    #[test]
    fn a_signature_is_its_armour_alone() {
        let armour = "-----BEGIN PGP SIGNATURE-----\n\nZm9v\n-----END PGP SIGNATURE-----\n";
        assert_eq!(armoured(armour.as_bytes()).expect("armoured"), b"foo");
        assert_eq!(
            armoured(format!("\n\r\n{armour}\n\n").as_bytes()).expect("blank lines around it"),
            b"foo"
        );
        for broken in [
            format!("text\n{armour}"),
            format!("{armour}text\n"),
            armour.replace("SIGNATURE-----\n\n", "MESSAGE-----\n\n"),
            String::new(),
        ] {
            assert!(armoured(broken.as_bytes()).is_err(), "{broken:?}");
        }
        assert!(armoured(&[0xff, 0xfe]).is_err(), "not text");
    }

    /// Verifies: REQ-SIGN-21. Technique: partition.
    /// Oracle: specification (RFC 9580, 4.2: a packet's first bit is set).
    #[test]
    fn a_signature_is_binary_by_its_first_byte_alone() {
        assert!(binary(&[0xc2, 0x00]), "a packet in the current framing");
        assert!(binary(&[0x89]), "a packet in the legacy framing");
        assert!(!binary(b"-----BEGIN PGP SIGNATURE-----"), "armour");
        assert!(!binary(b""), "nothing");
    }
}
