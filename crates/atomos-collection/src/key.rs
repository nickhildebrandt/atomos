// SPDX-License-Identifier: Apache-2.0

//! A collection's key, one for each generation (decision 0316 point 4):
//! 256 random bits of the register's kind `collection`, wrapped by the
//! one HPKE wrap to every device the roster names as a recipient and to
//! the person's recovery key -- that through atomos-recovery's one wrap --
//! and committed to over every wrap ([`Commitment`], archreview-r155's
//! finding 6), so that every recipient holds the key it opened to the one
//! every other opened. No key of the person's spans devices: a device that
//! leaves gets no wrap of the next generation (passwordmanagerdesign's
//! review C1).
//!
//! A device's wrap names its recipient in its `info` -- the collection, the
//! generation and the device, after `atomos collection key v1` -- so that
//! a wrap taken from one recipient, generation or collection opens for no
//! other (review L21); the recovery key's names the collection and the
//! generation as its use.

use atomos_cryptography::hpke::{self, Commitment, PrivateKey};
use atomos_cryptography::policy::keys::KeyKind;
use atomos_cryptography::{Refused, random};
use atomos_secret::Key;

use crate::batch::{Keys, To, Wrap};
use crate::id::{CollectionId, DeviceId, Generation};
use crate::roster::Roster;

/// The label every wrap's `info`, and the recovery wrap's use, begins with.
const LABEL: &[u8] = b"atomos collection key v1";

/// A generation of a collection's key, as a device holds it once opened.
pub struct CollectionKey {
    generation: Generation,
    key: Key,
}

impl std::fmt::Debug for CollectionKey {
    /// Its generation alone: nothing of the key is printed.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CollectionKey")
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

atomos_error::error! {
    /// Why a generation of a collection's key was not made.
    #[derive(Debug)]
    pub enum Unmade {
        /// No key could be drawn.
        #[error("no collection key could be drawn")]
        Drawn(#[source] random::Unmade),
        /// A recipient the roster names is no device it knows.
        #[error("the roster names {device} as a recipient and knows no such device")]
        Unknown {
            /// The device.
            device: DeviceId,
        },
        /// A wrap or the commitment could not be made.
        #[error("the collection key could not be wrapped")]
        Wrapped(#[source] Refused),
    }
}

atomos_error::error! {
    /// Why a device holds no key of a generation's entry.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Unopened {
        /// The entry holds no wrap to the device.
        #[error("the generation's key is wrapped to every recipient but this device")]
        NotWrapped,
        /// Its wrap does not open for the device.
        #[error("the generation's wrap to this device does not open")]
        Shut,
        /// The key it opened is not the one the entry commits to.
        #[error("the key this device opened is not the one the generation commits to")]
        Uncommitted,
    }
}

impl CollectionKey {
    /// A new key of `generation`, drawn.
    ///
    /// # Errors
    ///
    /// [`Unmade::Drawn`], where no key could be drawn.
    pub fn drawn(generation: Generation) -> Result<Self, Unmade> {
        Ok(Self {
            generation,
            key: random::key(KeyKind::Collection).map_err(Unmade::Drawn)?,
        })
    }

    /// Its generation.
    #[must_use]
    pub fn generation(&self) -> Generation {
        self.generation
    }

    /// The key.
    pub(crate) fn key(&self) -> &Key {
        &self.key
    }

    /// The same key of the same generation, a second box of it.
    pub(crate) fn copied(&self) -> Self {
        Self {
            generation: self.generation,
            key: Key::new(Box::new(*self.key.expose_secret())),
        }
    }

    /// The entry of this generation of `collection`'s key: wrapped to every
    /// recipient `roster` names now and to the person's recovery key, and
    /// committed to over the wraps.
    ///
    /// # Errors
    ///
    /// [`Unmade::Unknown`] where the roster names a recipient it knows no
    /// device of, and [`Unmade::Wrapped`] where a wrap or the commitment
    /// could not be made.
    pub fn entry(&self, collection: CollectionId, roster: &impl Roster) -> Result<Keys, Unmade> {
        let mut wraps = Vec::new();
        for id in roster.recipients() {
            let device = roster.device(&id).ok_or(Unmade::Unknown { device: id })?;
            wraps.push(Wrap {
                to: To::Device(id),
                suite: device.suite,
                wrapped: hpke::wrap(
                    &device.encryption,
                    &info(collection, self.generation, &To::Device(id)),
                    &self.key,
                )
                .map_err(Unmade::Wrapped)?,
            });
        }
        let recovery = roster.recovery();
        wraps.push(Wrap {
            to: To::Recovery,
            suite: crate::suite::Suite::HpkeMlkem1024P384,
            wrapped: recovery
                .wrap(&info(collection, self.generation, &To::Recovery), &self.key)
                .map_err(Unmade::Wrapped)?,
        });
        let commitment = Commitment::of(&self.key, wrapped(&wraps)).map_err(Unmade::Wrapped)?;
        Ok(Keys {
            generation: self.generation,
            wraps,
            commitment,
        })
    }

    /// The key `entry` wraps to `device`, whose key pair is `holder`, of
    /// `collection`: opened and held to the entry's commitment.
    ///
    /// # Errors
    ///
    /// [`Unopened`], where it holds no wrap to the device, the wrap does not
    /// open, or the key it opens is not the one committed to.
    pub fn opened(
        collection: CollectionId,
        entry: &Keys,
        device: DeviceId,
        holder: &PrivateKey,
    ) -> Result<Self, Unopened> {
        let to = To::Device(device);
        let wrap = entry
            .wraps
            .iter()
            .find(|wrap| wrap.to == to)
            .ok_or(Unopened::NotWrapped)?;
        let key = hpke::unwrap(
            holder,
            &info(collection, entry.generation, &to),
            &wrap.wrapped,
        )
        .map_err(|_| Unopened::Shut)?;
        Self::committed(entry, key)
    }

    /// The key `entry` wraps to the person's recovery key, opened by their
    /// recovery code `code` for `scope`: what a recovering device opens a
    /// collection with.
    ///
    /// # Errors
    ///
    /// [`Unopened`], as [`CollectionKey::opened`]'s.
    pub fn recovered(
        collection: CollectionId,
        entry: &Keys,
        code: &atomos_recovery::Code<atomos_recovery::PersonalRecoveryCode>,
        scope: &atomos_recovery::Scope,
    ) -> Result<Self, Unopened> {
        let wrap = entry
            .wraps
            .iter()
            .find(|wrap| wrap.to == To::Recovery)
            .ok_or(Unopened::NotWrapped)?;
        let key = code
            .unwrap(
                scope,
                &info(collection, entry.generation, &To::Recovery),
                &wrap.wrapped,
            )
            .map_err(|_| Unopened::Shut)?;
        Self::committed(entry, key)
    }

    /// `key` as `entry`'s generation, where the entry commits to it.
    fn committed(entry: &Keys, key: Key) -> Result<Self, Unopened> {
        match entry.commitment.holds(&key, wrapped(&entry.wraps)) {
            Ok(true) => Ok(Self {
                generation: entry.generation,
                key,
            }),
            Ok(false) | Err(_) => Err(Unopened::Uncommitted),
        }
    }
}

/// The wraps' bytes, in their order.
fn wrapped(wraps: &[Wrap]) -> impl Iterator<Item = &[u8]> {
    wraps.iter().map(|wrap| &wrap.wrapped.bytes()[..])
}

/// The `info` of a wrap of `collection`'s key of `generation` to `to`: the
/// label, the collection, the generation, and the device where it is one.
fn info(collection: CollectionId, generation: Generation, to: &To) -> Vec<u8> {
    let mut info = LABEL.to_vec();
    info.extend_from_slice(collection.bytes());
    info.extend_from_slice(&generation.number().to_be_bytes());
    match to {
        To::Device(device) => {
            info.push(0);
            info.extend_from_slice(device.bytes());
        }
        To::Recovery => info.push(1),
    }
    info
}
