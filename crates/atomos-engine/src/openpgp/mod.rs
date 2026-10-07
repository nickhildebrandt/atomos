// SPDX-License-Identifier: Apache-2.0

//! Checking the signature Debian's archive puts on what it publishes (Q-083).
//!
//! The archive says which packages it holds in `InRelease`, a clear-signed
//! message, and a build may take that message's word only once a key the base
//! image already trusts is shown to have said it (§13). This is the check: the
//! OpenPGP framing around a signature -- armour, packets, keys and their
//! bindings, the canonical form of a signed text -- and nothing else of
//! OpenPGP.
//!
//! **No cryptography of our own.** RSA with PKCS #1 v1.5 padding and Ed25519
//! are `ring`'s, which the build already links; SHA-2 is `ring`'s; so is the
//! SHA-1 a version-4 fingerprint is, which names a key and protects nothing.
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
mod key;
mod packet;
mod signature;

pub use cleartext::{Verified, verify};
pub use key::Keyring;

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
