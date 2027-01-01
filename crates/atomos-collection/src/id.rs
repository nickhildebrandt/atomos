// SPDX-License-Identifier: Apache-2.0

//! What a collection's batches name: the collection, a device, a record, a
//! key's generation, and a log's head as a writer saw it.

use std::marker::PhantomData;

use atomos_ledger::hash::Hash;

/// How many bytes an identifier is: 128 random bits, drawn where the thing
/// it names is made.
pub const IDENTIFIER: usize = 16;

/// An identifier of 128 bits, of the thing `M` marks: each kind a type of
/// its own, so that a device's is never taken for a record's.
pub struct Identifier<M>([u8; IDENTIFIER], PhantomData<fn() -> M>);

/// What an [`Identifier`] names, by the name its type is written with: what
/// its [`std::fmt::Debug`] says, so that a device's is told from a record's
/// where either is printed.
pub trait Named: sealed::Sealed {
    /// The identifier's type's name: `CollectionId`, `DeviceId` or
    /// `RecordId`.
    const NAME: &'static str;
}

/// What a [`CollectionId`] names: a collection, one log, one key per
/// generation, one reach.
#[derive(Debug)]
pub enum Collections {}

/// What a [`DeviceId`] names: a device of the person's roster, which writes
/// and signs batches.
#[derive(Debug)]
pub enum Devices {}

/// What a [`RecordId`] names: a record of a collection, the same through
/// all its changes.
#[derive(Debug)]
pub enum Records {}

impl Named for Collections {
    const NAME: &'static str = "CollectionId";
}

impl Named for Devices {
    const NAME: &'static str = "DeviceId";
}

impl Named for Records {
    const NAME: &'static str = "RecordId";
}

mod sealed {
    /// What [`super::Named`] is bounded by, so that no kind but the three
    /// of this module names an identifier.
    pub trait Sealed {}
    impl Sealed for super::Collections {}
    impl Sealed for super::Devices {}
    impl Sealed for super::Records {}
}

/// A collection's identifier.
pub type CollectionId = Identifier<Collections>;

/// A device's identifier.
pub type DeviceId = Identifier<Devices>;

/// A record's identifier.
pub type RecordId = Identifier<Records>;

impl<M> Identifier<M> {
    /// The identifier `bytes` are.
    #[must_use]
    pub const fn of(bytes: [u8; IDENTIFIER]) -> Self {
        Self(bytes, PhantomData)
    }

    /// A new one, drawn from the generator for public values.
    ///
    /// # Errors
    ///
    /// [`atomos_cryptography::random::Unavailable`], where the machine gives
    /// no randomness.
    pub fn drawn() -> Result<Self, atomos_cryptography::random::Unavailable> {
        Ok(Self::of(atomos_cryptography::random::public_array()?))
    }

    /// Its bytes.
    #[must_use]
    pub const fn bytes(&self) -> &[u8; IDENTIFIER] {
        &self.0
    }
}

impl<M> Clone for Identifier<M> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<M> Copy for Identifier<M> {}

impl<M> PartialEq for Identifier<M> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl<M> Eq for Identifier<M> {}

impl<M> PartialOrd for Identifier<M> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl<M> Ord for Identifier<M> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.cmp(&other.0)
    }
}

impl<M> std::hash::Hash for Identifier<M> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl<M: Named> std::fmt::Debug for Identifier<M> {
    /// Its type's name and its bytes in lower-case hexadecimal, as
    /// [`std::fmt::Display`] writes them: `DeviceId(0101...)`.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}({self})", M::NAME)
    }
}

impl<M> std::fmt::Display for Identifier<M> {
    /// Its bytes in lower-case hexadecimal.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&atomos_hexadecimal::encode(self.0))
    }
}

impl CollectionId {
    /// The origin of its log: `atomos-collection/<identifier>`.
    #[must_use]
    pub fn origin(&self) -> String {
        format!("atomos-collection/{self}")
    }
}

impl DeviceId {
    /// The name its checkpoints are signed under: `device-<identifier>`.
    #[must_use]
    pub fn name(&self) -> String {
        format!("device-{self}")
    }
}

/// A generation of a collection's key: the first is 1, and each new one is
/// the one before it and one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Generation(u32);

impl Generation {
    /// A collection's first generation.
    pub const FIRST: Self = Self(1);

    /// The generation `number` is, where it is one: 1 and above.
    #[must_use]
    pub const fn of(number: u32) -> Option<Self> {
        if number == 0 {
            None
        } else {
            Some(Self(number))
        }
    }

    /// Its number.
    #[must_use]
    pub const fn number(self) -> u32 {
        self.0
    }

    /// The generation after it, where there is one.
    #[must_use]
    pub const fn next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(number) => Some(Self(number)),
            None => None,
        }
    }
}

impl std::fmt::Display for Generation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(formatter)
    }
}

/// A log's head as a writer verified it: its size and its tree's root --
/// the collection's own, the roster's, or another collection's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Head {
    /// How many entries the log held.
    pub size: u64,
    /// The root of the tree over them.
    pub root: Hash,
}

impl Head {
    /// The head of a log with no entry.
    pub const EMPTY: Self = Self {
        size: 0,
        root: atomos_ledger::hash::EMPTY,
    };
}
