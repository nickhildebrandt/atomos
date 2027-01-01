// SPDX-License-Identifier: Apache-2.0

//! What a collection asks of the person's roster: the one trait a batch's
//! author and a key's recipients are judged by. The roster itself -- its
//! one writer, enrolment, revocation, recovery and re-rooting -- is
//! 23-credentialroster's, which implements this trait; a collection reads
//! it and adds no device.

use atomos_cryptography::hpke;
use atomos_cryptography::signature::PublicKey;
use atomos_recovery::{PersonalRecoveryCode, Recipient};

use crate::id::{DeviceId, Head};
use crate::suite::Suite;

/// What an entry does, as the roster's roles are judged by it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Act {
    /// A record written or changed.
    Record,
    /// A record removed.
    Removal,
    /// A generation of the collection's key, or wraps of one.
    Keys,
    /// A statement of which entries a prune may take away.
    Pruning,
}

impl Act {
    /// Every act.
    pub const ALL: [Self; 4] = [Self::Record, Self::Removal, Self::Keys, Self::Pruning];
}

/// A device as the roster knows it: whose batches and checkpoints are
/// taken by its signing key, and to whom a collection's key is wrapped.
#[derive(Debug, Clone)]
pub struct Device {
    /// Its identifier.
    pub id: DeviceId,
    /// The public half of its signing key, RFC 10073's composite.
    pub signing: PublicKey,
    /// The public half of the key a collection's key is wrapped to.
    pub encryption: hpke::PublicKey,
    /// The suite of that key, from the closed list.
    pub suite: Suite,
}

/// The person's roster, as a collection reads it.
pub trait Roster {
    /// The roster's head as this device verified it: named in every batch
    /// it writes, so that a batch is judged against the roster its author
    /// saw.
    fn head(&self) -> Head;

    /// Every device the roster names, those removed since among them, so
    /// that what they signed before is still read: the keys every batch's
    /// author and every checkpoint is checked by. A removed device's key
    /// thus still signs a checkpoint a device takes; a device holding the
    /// checkpoint it verified last refuses any put back before it, and a
    /// device that holds none is given one with its enrolment
    /// (23-credentialroster).
    fn devices(&self) -> &[Device];

    /// The devices a new generation of the collection's key is wrapped to
    /// now.
    fn recipients(&self) -> Vec<DeviceId>;

    /// Whether `device` may write an entry that does `act`, judged against
    /// the roster's head `seen` its batch names: a head the view verified as
    /// its roster's, and no head before the device's removal -- the author
    /// names it, so a view that took an older one would let a removed
    /// device write.
    fn admits(&self, device: &DeviceId, act: Act, seen: &Head) -> bool;

    /// The person's recovery key, which every generation of the
    /// collection's key is wrapped to as well.
    fn recovery(&self) -> &Recipient<PersonalRecoveryCode>;

    /// The device `id`, where the roster names it.
    fn device(&self, id: &DeviceId) -> Option<&Device> {
        self.devices().iter().find(|device| device.id == *id)
    }
}
