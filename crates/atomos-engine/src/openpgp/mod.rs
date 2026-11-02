// SPDX-License-Identifier: Apache-2.0

//! Checking the signature Debian's archive puts on what it publishes (Q-083),
//! and the detached one a runtime's project puts beside its release (Q-212).
//!
//! The archive says which packages it holds in `InRelease`, a clear-signed
//! message, and a build may take that message's word only once a key the base
//! image already trusts is shown to have said it (§13). This is the check: the
//! OpenPGP framing around a signature -- armour, packets, keys and their
//! bindings, the canonical form of a signed text -- and nothing else of
//! OpenPGP.
//!
//! **No cryptography of our own.** RSA with PKCS #1 v1.5 padding and Ed25519
//! are OpenSSL's (decision 0040); so are SHA-2 and the SHA-1 a version-4
//! fingerprint is, which names a key and protects nothing.
//! What is ours is a few hundred lines of parsing, held to the narrowest form
//! that reads what Debian signs:
//!
//! - **version 4** keys and signatures, the only ones the archive's keyring
//!   holds;
//! - **RSA of 2048 to 8192 bits, and Ed25519** -- the archive's keys are RSA
//!   4096, its release keys Ed25519;
//! - **SHA-256, -384 and -512**: a signature over SHA-1 or MD5 counts for
//!   nothing;
//! - a **signing subkey only with its primary's binding and its own signature
//!   back** -- the cross-certification, without which anybody could claim
//!   somebody else's subkey -- and only while neither is revoked or expired.
//!
//! Security-relevant parsing has a long history of holes, so this is fuzzed
//! in the `fuzz` stage, and its verdicts are held to `gpgv`'s and `sqv`'s --
//! the verifier apt itself runs -- on Debian's own messages and on broken
//! copies of them, in the `oracle` tests. Neither tool is anywhere near a
//! build path.

mod armor;
mod cleartext;
mod detached;
mod key;
mod packet;
mod signature;

pub use cleartext::{Verified, verify};
pub use detached::verify_detached;
pub use key::Keyring;

use signature::{Kind, Signature};

/// The most signatures one message carries: Debian's carry three.
const MOST_SIGNATURES: usize = 16;

/// `now`, as OpenPGP counts time: seconds since 1970, in 32 bits.
fn seconds(now: std::time::SystemTime) -> Result<u32, Error> {
    now.duration_since(std::time::SystemTime::UNIX_EPOCH)
        .ok()
        .and_then(|since| u32::try_from(since.as_secs()).ok())
        .ok_or_else(|| Error::Malformed("a clock outside what OpenPGP can say".to_owned()))
}

/// The signatures in a decoded signature block: one to [`MOST_SIGNATURES`],
/// each a signature packet, those of a version this does not read left out.
///
/// One over a digest OpenPGP does not name refuses the block, as sqv refuses
/// it: no signer makes one, so it is a signature somebody changed -- where a
/// weak digest, SHA-1, is one a signer once made, and counts for nothing.
fn signatures(block: &[u8]) -> Result<Vec<Signature>, Error> {
    let signatures: Vec<Signature> = packet::packets(block)?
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
    if signatures.iter().any(|signature| !signature.digest_named()) {
        return Err(Error::Malformed(
            "a signature over a digest OpenPGP does not name".to_owned(),
        ));
    }
    if signatures.is_empty() || signatures.len() > MOST_SIGNATURES {
        return Err(Error::Malformed(format!(
            "{} signatures, where one to {MOST_SIGNATURES} are read",
            signatures.len()
        )));
    }
    Ok(signatures)
}

/// The fingerprints of the keys in `keyring` whose signatures of `kind` --
/// on `what`, for the message that says otherwise -- hold over `signed` at
/// `now`: the clear-signed message's rule and the detached signature's.
///
/// A signature by a key the keyring does not hold, or no longer trusts --
/// expired, revoked -- counts for nothing either way, which is how one key
/// hands over to the next. A signature that names a key the keyring trusts
/// and does **not** verify refuses the whole message: that is what a forgery
/// looks like.
fn judged(
    keyring: &Keyring,
    signatures: &[Signature],
    (kind, what): (Kind, &str),
    signed: &[u8],
    now: u32,
) -> Result<Vec<String>, Error> {
    let signers = keyring.signers(now);
    let mut good = Vec::new();
    let mut why = Vec::new();
    for signature in signatures {
        if signature.kind != kind {
            return Err(Error::Malformed(format!(
                "a signature on {what} that is not over what it is"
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
        if !signature.made_by(&key.public, &[signed]) {
            return Err(Error::Forged(issuer(signature)));
        }
        good.push(hex(&key.fingerprint));
    }
    if good.is_empty() {
        return Err(Error::Unsigned(why.join("; ")));
    }
    Ok(good)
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

/// The largest key file this reads: Debian's keyring is fifty-six kilobytes.
const LARGEST_KEYRING: usize = 4 << 20;

/// The largest signed message this reads: an `InRelease` is a few hundred
/// kilobytes.
const LARGEST_MESSAGE: usize = 16 << 20;

/// How far apart two clocks may be: a signature made a few minutes from now
/// by the archive's clock is one made now. Thirty minutes, as Sequoia allows.
pub(crate) const SKEW: u32 = 30 * 60;

/// Why a message or a key file was not taken.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// It is not what it says it is.
    #[error("not a well-formed OpenPGP file: {0}")]
    Malformed(String),

    /// A version or an algorithm this does not read -- inside a key file, a
    /// key that is left out rather than a reason to refuse the file.
    #[error("{0}, which this does not read")]
    Unsupported(String),

    /// A signature that names a key the image trusts, and was not made by it.
    #[error("a signature that names the trusted key {0} and was not made by it")]
    Forged(String),

    /// No signature on it was made by a key the image trusts to sign now.
    #[error("no signature on it holds: {0}")]
    Unsigned(String),
}
