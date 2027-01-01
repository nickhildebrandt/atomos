// SPDX-License-Identifier: Apache-2.0

//! The one wrap of a key to a holder (decision 0074; simpler-r29's finding
//! 6): a 256-bit key sealed to the holder's public key by the suite's
//! single-shot encryption -- RFC 9180 section 6.1's `SealBase`, the
//! encapsulated key and the one message its context seals -- under the
//! caller's `info`, which names what the key is and for whom, so that a
//! wrap made for one use opens for no other.
//!
//! **One form, its reader.** A wrap is [`WRAPPED`] bytes: the encapsulated
//! key's [`ENCAPSULATED_KEY`], then the key sealed with its [`TAG`]. It
//! names no recipient: whose it is, is the envelope's to say -- a
//! collection's key entry names a device, the vault's line a fingerprint
//! -- and a reader refuses any other length ([`Wrapped::read`]).
//!
//! **A key wrapped to several holders commits to itself** (archreview-r155's
//! finding 6): where a container wraps one key to more than one holder, a
//! holder's wrap opening proves only that the key it opened is the one its own
//! wrap holds. The container carries a [`Commitment`] -- HMAC-SHA-256 under a
//! key HKDF-SHA-256 derives from the wrapped key, the policy's ([`crate::mac`],
//! [`mod@crate::derive`]), over every wrap in order, each its length first --
//! which every holder checks with the key it opened before it trusts it, so
//! that two wraps of different keys under one container are refused by both
//! their holders, as age's header MAC refuses them (C2SP age).

use atomos_secret::{KEY, Key};

use super::context::{RecipientContext, SenderContext, TAG, Unopened};
use super::hybrid::{ENCAPSULATED_KEY, EncapsulatedKey, PrivateKey, PublicKey};
use crate::{Refused, derive, mac};

/// How long a wrap is, in bytes: the encapsulated key, the key, its tag.
pub const WRAPPED: usize = ENCAPSULATED_KEY + KEY + TAG;

/// How long a commitment is, in bytes: the policy's MAC's.
pub const COMMITMENT: usize = mac::LENGTH;

/// The label the commitment's key is derived under.
const COMMITTING: &[u8] = b"atomos key commitment v1";

/// A key wrapped to one holder, as [`wrap`] made it: [`WRAPPED`] bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct Wrapped(Box<[u8; WRAPPED]>);

impl std::fmt::Debug for Wrapped {
    /// By its name alone: the bytes say nothing a reader wants.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Wrapped")
    }
}

atomos_error::error! {
    /// Bytes that are no wrap: not [`WRAPPED`] of them, or an encapsulated key
    /// whose point is none of P-384's.
    #[error(
        "a wrapped key is {WRAPPED} bytes with an encapsulated key of the suite's, and these are not"
    )]
    #[derive(Debug, PartialEq, Eq)]
    pub struct Unreadable;
}

impl Wrapped {
    /// The wrap `bytes` write.
    ///
    /// # Errors
    ///
    /// [`Unreadable`] where they are not [`WRAPPED`] bytes, or their
    /// encapsulated key is none of the suite's.
    pub fn read(bytes: &[u8]) -> Result<Self, Unreadable> {
        let whole: [u8; WRAPPED] = bytes.try_into().map_err(|_| Unreadable)?;
        EncapsulatedKey::read(&whole[..ENCAPSULATED_KEY]).map_err(|_| Unreadable)?;
        Ok(Self(Box::new(whole)))
    }

    /// Its bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8; WRAPPED] {
        &self.0
    }
}

/// `key` wrapped to `holder` under `info`.
///
/// # Errors
///
/// [`Refused`] where OpenSSL refused.
pub fn wrap(holder: &PublicKey, info: &[u8], key: &Key) -> Result<Wrapped, Refused> {
    let (encapsulated, mut context) = SenderContext::new(holder, info)?;
    let sealed = context.seal(b"", key.expose_secret())?;
    let mut whole = Box::new([0u8; WRAPPED]);
    whole[..ENCAPSULATED_KEY].copy_from_slice(encapsulated.bytes());
    whole[ENCAPSULATED_KEY..].copy_from_slice(&sealed);
    Ok(Wrapped(whole))
}

/// The key `wrapped` holds for `holder` under `info`.
///
/// # Errors
///
/// [`Unopened`] where it was wrapped to another holder, under another
/// `info`, or was changed.
pub fn unwrap(holder: &PrivateKey, info: &[u8], wrapped: &Wrapped) -> Result<Key, Unopened> {
    let (encapsulated, sealed) = wrapped.0.split_at(ENCAPSULATED_KEY);
    let encapsulated = EncapsulatedKey::read(encapsulated).map_err(|_| Unopened)?;
    let mut context = RecipientContext::new(holder, &encapsulated, info).map_err(|_| Unopened)?;
    let opened = context.open(b"", sealed)?;
    let mut key = Key::default();
    key.expose_secret_mut()
        .copy_from_slice(opened.expose_secret().get(..KEY).ok_or(Unopened)?);
    Ok(key)
}

/// A key's commitment over the wraps a container holds of it: the policy's
/// MAC under a key derived from the key, over each wrap, its length first,
/// in their order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Commitment([u8; COMMITMENT]);

impl Commitment {
    /// The commitment of `key` over `wraps`.
    ///
    /// # Errors
    ///
    /// [`Refused`] where OpenSSL refused.
    pub fn of<'w>(key: &Key, wraps: impl IntoIterator<Item = &'w [u8]>) -> Result<Self, Refused> {
        Ok(Self(mac_over(key, wraps)?))
    }

    /// The commitment `bytes` hold, as a container carries it.
    #[must_use]
    pub const fn read(bytes: [u8; COMMITMENT]) -> Self {
        Self(bytes)
    }

    /// Its bytes.
    #[must_use]
    pub const fn bytes(&self) -> &[u8; COMMITMENT] {
        &self.0
    }

    /// Whether it commits `key` to `wraps`, compared in constant time: what
    /// a holder asks of the key it opened before it trusts it.
    ///
    /// # Errors
    ///
    /// [`Refused`] where OpenSSL refused.
    pub fn holds<'w>(
        &self,
        key: &Key,
        wraps: impl IntoIterator<Item = &'w [u8]>,
    ) -> Result<bool, Refused> {
        Ok(crate::secret::equal(&mac_over(key, wraps)?, &self.0))
    }
}

/// The policy's MAC under the key `key` gives for its commitment, over
/// `wraps`.
fn mac_over<'w>(
    key: &Key,
    wraps: impl IntoIterator<Item = &'w [u8]>,
) -> Result<[u8; COMMITMENT], Refused> {
    let mut committing = Key::default();
    derive::subkey(
        key.expose_secret(),
        COMMITTING,
        committing.expose_secret_mut(),
    )?;
    let mut message = mac::Key::new(&committing)?.message()?;
    for wrap in wraps {
        message.update(&u64::try_from(wrap.len()).unwrap_or(u64::MAX).to_be_bytes())?;
        message.update(wrap)?;
    }
    Ok(message.finish()?)
}

#[cfg(test)]
mod tests;
