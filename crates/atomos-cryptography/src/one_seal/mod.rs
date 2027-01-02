// SPDX-License-Identifier: Apache-2.0

//! A seal under a key used once ([`policy::ONE_SEAL`]): AES-256-GCM under a
//! key HKDF-SHA-384 derives from a long-lived key for one seal alone --
//! extracted under a 256-bit salt drawn for that seal, expanded under the
//! caller's label -- its nonce all zero and its tag 128 bits. What a
//! synchronised collection's entries are sealed with (decision 0316 point
//! 4; personalsecrets' finding A19): AES-256-GCM is every browser's and
//! every peer's, and a key that seals once cannot repeat a nonce, so the
//! long-lived seal's AES-256-GCM-SIV ([`crate::seal`]) has nothing to
//! resist here.
//!
//! **Each key seals once, by its type.** A [`OneTimeKey`] is made with
//! its salt drawn inside it ([`OneTimeKey::new`]: there is no parameter
//! for one), and [`OneTimeKey::seal`] takes it by value: the derived key
//! goes into its one sealing call and cannot be named again, so no second
//! seal under it compiles, and no function here takes a key and a nonce.
//! The caller binds the salt into its associated data
//! ([`OneTimeKey::salt`]) before it seals; a sealed thing changed --
//! re-based, merged -- is sealed anew, under a new [`OneTimeKey`] and so a
//! new salt and key.
//!
//! ```compile_fail,E0382
//! // A sealing's key seals once: a second seal does not compile.
//! use atomos_cryptography::one_seal::OneTimeKey;
//! use atomos_secret::Key;
//! let long_lived = Key::default();
//! let sealing = OneTimeKey::new(&long_lived, b"atomos example v1").expect("derived");
//! let first = sealing.seal(b"bound", b"once").expect("sealed");
//! let second = sealing.seal(b"bound", b"twice").expect("sealed");
//! ```
//!
//! ```
//! // Sealed once, opened under the same long-lived key, label and salt.
//! use atomos_cryptography::one_seal::{Opening, OneTimeKey};
//! use atomos_secret::Key;
//! let long_lived = Key::default();
//! let sealing = OneTimeKey::new(&long_lived, b"atomos example v1")?;
//! let salt = *sealing.salt();
//! let sealed = sealing.seal(salt.bytes(), b"a secret")?;
//! let opened = Opening::new(&long_lived, b"atomos example v1", &salt)?
//!     .open(salt.bytes(), &sealed)?;
//! assert_eq!(opened.expose_secret(), b"a secret");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! **No key commitment is needed** (A19): every holder of the long-lived
//! key derives the same one-time key from it, and the long-lived key's own
//! commitment is its owner's -- a collection's key entry commits to its key
//! ([`crate::hpke::Commitment`]).

use atomos_openssl::cipher::Cipher;
use atomos_openssl::cipher_ctx::CipherCtx;
use atomos_secret::{Buffer, Key, SecretBox};

use crate::{Refused, derive, policy, random};

/// How long a salt is, in bytes: the policy's.
pub const SALT: usize = policy::ONE_SEAL.salt;

/// How long a sealed thing's tag is, in bytes, after its sealed bytes: the
/// policy's.
pub const TAG: usize = policy::ONE_SEAL.tag;

/// How long the nonce is, in bytes: the policy's, all of them zero.
const NONCE: usize = policy::ONE_SEAL.nonce;

/// The cipher's key, in bytes: the policy's AEAD's.
const KEY: usize = policy::ONE_SEAL.aead.key();

// The cipher fetched is the policy's: a policy that named another would not
// build, rather than seal with one it does not name.
const _: () = assert!(matches!(policy::ONE_SEAL.aead, policy::Aead::Aes256Gcm));
const _: () = assert!(matches!(
    policy::ONE_SEAL.derivation,
    policy::Digest::Sha384
));

/// The salt a key was derived under, drawn for one seal alone: not secret,
/// carried beside the sealed thing and bound into its associated data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Salt([u8; SALT]);

impl Salt {
    /// The salt `bytes` hold: [`SALT`] of them, as a sealed thing carries
    /// it.
    #[must_use]
    pub const fn read(bytes: [u8; SALT]) -> Self {
        Self(bytes)
    }

    /// Its bytes.
    #[must_use]
    pub const fn bytes(&self) -> &[u8; SALT] {
        &self.0
    }
}

/// A thing that did not open: its tag does not check under the key its
/// long-lived key, label and salt derive, or it is shorter than a tag.
/// Deliberately nothing more.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("a thing sealed under a one-time key did not open")]
pub struct Unopened;

/// A key derived for one seal, and the salt it was derived under: made
/// only by [`OneTimeKey::new`], which draws the salt, and spent by
/// [`OneTimeKey::seal`].
pub struct OneTimeKey {
    key: SecretBox<[u8; KEY]>,
    salt: Salt,
}

impl std::fmt::Debug for OneTimeKey {
    /// Its salt alone: nothing of its key is printed.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OneTimeKey")
            .field("salt", &self.salt)
            .finish_non_exhaustive()
    }
}

impl OneTimeKey {
    /// A key for one seal, derived from `from` under `label` and a salt
    /// drawn here: HKDF-SHA-384, the salt extracted with, the label
    /// expanded under.
    ///
    /// # Errors
    ///
    /// [`Refused`] where no salt could be drawn or OpenSSL refused the
    /// derivation.
    pub fn new(from: &Key, label: &[u8]) -> Result<Self, Refused> {
        let salt = Salt(random::public_array().map_err(|unavailable| unavailable.why)?);
        Ok(Self {
            key: derived(from, label, &salt)?,
            salt,
        })
    }

    /// The salt its key was derived under, for the caller's associated
    /// data.
    #[must_use]
    pub fn salt(&self) -> &Salt {
        &self.salt
    }

    /// `plain` sealed under its key, bound to `aad`: its ciphertext, then
    /// its [`TAG`]. The key is spent: it seals nothing more.
    ///
    /// # Errors
    ///
    /// [`Refused`] where OpenSSL refused.
    pub fn seal(self, aad: &[u8], plain: &[u8]) -> Result<Vec<u8>, Refused> {
        // Room for the cipher's block beyond the plain text, as OpenSSL's
        // update asks; GCM writes the plain text's length alone.
        let mut sealed = vec![0u8; plain.len() + TAG];
        let cipher = cipher()?;
        let mut context = CipherCtx::new()?;
        context.encrypt_init(
            Some(&cipher),
            Some(self.key.expose_secret()),
            Some(&[0u8; NONCE]),
        )?;
        context.cipher_update(aad, None)?;
        let written = context.cipher_update(plain, Some(&mut sealed))?;
        let written = written + context.cipher_final(&mut sealed[written..])?;
        sealed.truncate(written);
        let mut tag = [0u8; TAG];
        context.tag(&mut tag)?;
        sealed.extend_from_slice(&tag);
        Ok(sealed)
    }
}

/// The key a sealing used, derived again to open what it sealed: made by
/// [`Opening::new`] from the same long-lived key, label and salt, and spent
/// by [`Opening::open`].
pub struct Opening {
    key: SecretBox<[u8; KEY]>,
}

impl std::fmt::Debug for Opening {
    /// By its name alone.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Opening")
    }
}

impl Opening {
    /// The key `from` derives under `label` and `salt`, as
    /// [`OneTimeKey::new`] derived it.
    ///
    /// # Errors
    ///
    /// [`Refused`] where OpenSSL refused the derivation.
    pub fn new(from: &Key, label: &[u8], salt: &Salt) -> Result<Self, Refused> {
        Ok(Self {
            key: derived(from, label, salt)?,
        })
    }

    /// `sealed` opened, bound to `aad`, in a box that wipes it.
    ///
    /// # Errors
    ///
    /// [`Unopened`], whatever kept it shut.
    pub fn open(self, aad: &[u8], sealed: &[u8]) -> Result<Buffer, Unopened> {
        let length = sealed.len().checked_sub(TAG).ok_or(Unopened)?;
        let (body, tag) = sealed.split_at(length);
        // Opened straight into the secret memory it is kept in, room made
        // for a block more than the body.
        let mut plain = Buffer::new();
        plain.resize(length + TAG);
        let opened = (|| -> Result<usize, Refused> {
            let cipher = cipher()?;
            let mut context = CipherCtx::new()?;
            context.decrypt_init(
                Some(&cipher),
                Some(self.key.expose_secret()),
                Some(&[0u8; NONCE]),
            )?;
            context.set_tag(tag)?;
            context.cipher_update(aad, None)?;
            let out = plain.expose_secret_mut();
            let updated = context.cipher_update(body, Some(out))?;
            Ok(updated + context.cipher_final(&mut out[updated..])?)
        })();
        match opened {
            Ok(length) => {
                plain.truncate(length);
                Ok(plain)
            }
            Err(_) => {
                // What the cipher wrote before the tag was checked goes
                // with the box, which wipes it.
                Err(Unopened)
            }
        }
    }
}

/// AES-256-GCM, the policy's ([`policy::ONE_SEAL`]), as the assertion above
/// holds it.
fn cipher() -> Result<Cipher, Refused> {
    Ok(Cipher::aes_256_gcm()?)
}

/// The key `from` gives for one seal under `label` and `salt`.
fn derived(from: &Key, label: &[u8], salt: &Salt) -> Result<SecretBox<[u8; KEY]>, Refused> {
    let mut key = SecretBox::new(Box::new([0u8; KEY]));
    derive::hkdf(
        policy::ONE_SEAL.derivation,
        from.expose_secret(),
        Some(&salt.bytes()[..]),
        label,
        key.expose_secret_mut(),
    )?;
    Ok(key)
}

#[cfg(test)]
mod tests;
