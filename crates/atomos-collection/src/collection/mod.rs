// SPDX-License-Identifier: Apache-2.0

//! A collection: one log of atomos-ledger (decision 0307), each of its
//! entries one device's signed batch, opened by a device of the person's
//! roster, judged whole, written to, sealed anew and pruned.
//!
//! **Its order, rollback and forks are the ledger's.** The log's head is a
//! checkpoint signed by the device that appended last ([`Log::among`]),
//! held to the keys of the roster's devices; a device holds the newest
//! checkpoint it verified ([`Collection::pinned`]) and opens the log again
//! only where it extends it -- a shorter log is a rollback, one whose tree
//! is not a consistency proof's extension of it a fork, the two signed
//! notes the proof ([`Refused::Fork`]). Every batch names the head its
//! author verified, which the log's own tree is held to at its size; no
//! chain of hashes of this crate's own stands beside the ledger's.
//!
//! **A write is sealed where it lands.** [`Collection::write`] seals each
//! record at the place its batch takes in the log, so a write that loses
//! the head to another device's ([`Unwritten::Moved`]) is written again
//! from its records, sealed anew, never re-sent as it was.
//!
//! **Its reach is a type.** A [`Local`] collection's batches are the same
//! form, name their reach, and are refused by every collection of the
//! other reach; only a [`Synchronised`] one offers anything to a transport
//! ([`Collection::offered`]).

mod judge;

use std::marker::PhantomData;

use atomos_cryptography::hpke::PrivateKey;
use atomos_cryptography::signature::SigningKey;
use atomos_ledger::checkpoint;
use atomos_ledger::key::{Composite, Verifier};
use atomos_ledger::log::{self, Log, Reader};
use atomos_ledger::proof;
use atomos_ledger::store::Store;
use atomos_secret::{Buffer, Key};

use crate::batch::{Body, Entry, Reach, RecordKind, Seen, Signed};
use crate::id::{CollectionId, DeviceId, Generation, Head, RecordId};
use crate::key::{self as keys, CollectionKey};
use crate::record::{self, Place};
use crate::roster::Roster;

pub use judge::{Live, Passed, Refused, Skipped, State};

/// What a collection holds in its records: its content's type, written
/// into and read from the bytes a record seals.
pub trait Content: Sized {
    /// Why bytes are no content.
    type Malformed: std::error::Error + 'static;

    /// Its kind of record, bound into its seal.
    fn kind(&self) -> RecordKind;

    /// Its bytes, written into `into`, secret memory.
    fn write(&self, into: &mut Buffer);

    /// The content of the kind `kind` that `bytes` hold.
    ///
    /// # Errors
    ///
    /// [`Content::Malformed`], where they are none.
    fn read(kind: RecordKind, bytes: &[u8]) -> Result<Self, Self::Malformed>;
}

/// A collection's reach as a type: [`Synchronised`] or [`Local`].
pub trait Reached: sealed::Sealed {
    /// The reach its batches name.
    const REACH: Reach;
}

/// A collection whose batches are offered to the transport.
#[derive(Debug)]
pub enum Synchronised {}

/// A collection kept on its device alone.
#[derive(Debug)]
pub enum Local {}

mod sealed {
    /// What [`super::Reached`] is bounded by, so that no reach but the two
    /// of this module is written beyond it.
    pub trait Sealed {}
    impl Sealed for super::Synchronised {}
    impl Sealed for super::Local {}
}

impl Reached for Synchronised {
    const REACH: Reach = Reach::Synchronised;
}

impl Reached for Local {
    const REACH: Reach = Reach::Local;
}

/// The device a collection is opened on: its identifier, the seed of its
/// signing key and the key pair a collection's key is wrapped to it for --
/// its keyset, which the person's store holds.
pub struct Author {
    id: DeviceId,
    seed: Key,
    holder: PrivateKey,
}

impl std::fmt::Debug for Author {
    /// Its identifier alone.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Author")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl Author {
    /// The device `id`, its signing key made from `seed`, its key pair
    /// `holder`.
    #[must_use]
    pub fn new(id: DeviceId, seed: Key, holder: PrivateKey) -> Self {
        Self { id, seed, holder }
    }

    /// Its identifier.
    #[must_use]
    pub fn id(&self) -> DeviceId {
        self.id
    }

    /// Its signing key, as a batch is signed by it.
    fn signing(&self) -> Result<SigningKey, Unwritten> {
        SigningKey::from_seed(&self.seed).map_err(Unwritten::Key)
    }

    /// Its signing key, as the log's checkpoints are signed by it.
    fn signer(&self) -> Result<Composite, atomos_ledger::key::Error> {
        Composite::new(&self.id.name(), &self.seed)
    }
}

/// A change a write makes.
#[derive(Debug)]
pub enum Change<'c, C> {
    /// A record written, or written again: `content` under `record`.
    Put {
        /// The record.
        record: RecordId,
        /// Its content.
        content: &'c C,
    },
    /// A record removed.
    Remove(RecordId),
}

atomos_error::error! {
    /// Why a collection was not opened.
    #[derive(Debug)]
    pub enum Unopened {
        /// The device's signing key makes no signer of the log.
        #[error("the device's key signs no checkpoint")]
        Key(#[source] atomos_ledger::key::Error),
        /// A device of the roster has no key a checkpoint is checked by: the
        /// source names it, by the name its checkpoints are signed under. No
        /// roster gives it, as [`Collection::open`]'s verifiers say why; it
        /// stands for the ledger's refusal, should the name or the key's form
        /// ever change.
        #[error("a device of the roster has a key that checks no checkpoint")]
        Roster(#[source] atomos_ledger::key::Error),
        /// The log or a batch is not what the roster's devices wrote.
        #[error(transparent)]
        Refused(#[from] Refused),
    }
}

atomos_error::error! {
    /// Why a write was not appended.
    #[derive(Debug)]
    pub enum Unwritten {
        /// The collection has no key of its newest generation this device
        /// holds, or none at all.
        #[error("this device holds no key of the collection's newest generation")]
        Unheld,
        /// A record that stands is under a generation whose key this device
        /// does not hold, so it cannot be sealed anew.
        #[error("record {record} is under a key this device does not hold, and is not sealed anew")]
        Unreadable {
            /// The record.
            record: RecordId,
        },
        /// The device's signing key makes no key.
        #[error("the device's signing key could not be made")]
        Key(#[source] atomos_cryptography::signature::Unmade),
        /// A record could not be sealed.
        #[error("a record could not be sealed")]
        Sealed(#[from] record::Unsealed),
        /// A generation's key could not be made or wrapped.
        #[error("the collection's key could not be made")]
        Keys(#[from] keys::Unmade),
        /// A batch could not be signed, or is too long for one entry.
        #[error("a batch could not be written")]
        Batch(#[from] crate::batch::Unwritten),
        /// Another device appended first: the collection is opened again and
        /// the write made anew, every record sealed again at its new place.
        #[error("another device appended to the collection first")]
        Moved,
        /// The log did not take the batches.
        #[error("the collection's log did not take the batches")]
        Log(#[source] log::Error),
        /// What was appended is not what the roster's devices wrote: a store
        /// changed under the writer.
        #[error(transparent)]
        Refused(#[from] Refused),
        /// OpenSSL refused to derive a record's key, to open it to be sealed
        /// anew: no verdict on the record, which is not removed for it.
        #[error("a record's key could not be derived")]
        Derived(#[from] atomos_cryptography::Refused),
    }
}

atomos_error::error! {
    /// Why a record was not read.
    #[derive(Debug)]
    pub enum Unread<E: std::error::Error + 'static> {
        /// No record of that identifier stands.
        Absent {
            /// The record.
            record: RecordId,
        },
        /// This device holds no key of the record's generation.
        Unheld {
            /// The generation.
            generation: Generation,
        },
        /// It does not open.
        #[error(transparent)]
        Unopened(#[from] record::Unopened),
        /// OpenSSL refused to derive its key: no verdict on the record.
        Derived(#[from] atomos_cryptography::Refused),
        /// Its bytes are no content.
        Content {
            /// The record.
            record: RecordId,
            /// Why.
            #[source]
            why: E,
        },
    }
}

impl<E: std::error::Error + 'static> std::fmt::Display for Unread<E> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Absent { record } => {
                write!(formatter, "no record {record} stands in the collection")
            }
            Self::Unheld { generation } => write!(
                formatter,
                "this device holds no key of generation {generation}"
            ),
            Self::Unopened(inner) => std::fmt::Display::fmt(inner, formatter),
            Self::Derived(..) => formatter.write_str("the record's key could not be derived"),
            Self::Content { record, .. } => {
                write!(formatter, "record {record}'s content does not read")
            }
        }
    }
}

/// What a synchronised collection offers the transport: its batches from a
/// place on, and the checkpoint that covers them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    /// The checkpoint, as its signed note.
    pub note: String,
    /// The batches from the place asked for, in order.
    pub batches: Vec<Vec<u8>>,
}

/// A collection opened on a device.
pub struct Collection<S: Store, C: Content, R: Reached> {
    id: CollectionId,
    author: Author,
    log: Log<S, Composite>,
    state: State,
    others: Vec<(CollectionId, Head)>,
    kind: PhantomData<fn() -> (C, R)>,
}

impl<S: Store, C: Content, R: Reached> std::fmt::Debug for Collection<S, C, R> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Collection")
            .field("id", &self.id)
            .field("reach", &R::REACH)
            .field("size", &self.log.reader().checkpoint().size)
            .finish_non_exhaustive()
    }
}

impl<S: Store, C: Content, R: Reached> Collection<S, C, R> {
    /// The collection `id` in `store`, opened on the device `author` among
    /// the devices `roster` names: its log held to their keys and, where
    /// this device holds a checkpoint of it, `pinned`, to extend it; every
    /// batch judged. A store with no log begins one, its first checkpoint
    /// this device's.
    ///
    /// # Errors
    ///
    /// [`Unopened`], where a key makes no signer or verifier, and
    /// [`Refused`] -- the log or a batch is not what the roster's devices
    /// wrote, a rollback or a fork -- for the first such thing found.
    pub fn open(
        store: S,
        id: CollectionId,
        author: Author,
        roster: &impl Roster,
        pinned: Option<&str>,
    ) -> Result<Self, Unopened> {
        let verifiers = verifiers(roster)?;
        let signer = author.signer().map_err(Unopened::Key)?;
        let origin = id.origin();
        // A store with no log at all is a log put back to nothing where this
        // device verified one: refused before a new log is begun in it.
        if let Some(pinned) = pinned
            && store
                .head()
                .map_err(|why| Unopened::Refused(Refused::Log(log::Error::Store(why))))?
                .is_none()
        {
            let held = checkpoint::verified(pinned, &origin, &verifiers)
                .map_err(|why| Unopened::Refused(Refused::Log(log::Error::Head(why))))?;
            return Err(Unopened::Refused(Refused::Rollback {
                held: held.size,
                shown: 0,
            }));
        }
        let log = Log::among(store, signer, &origin, &verifiers)
            .map_err(|why| Unopened::Refused(Refused::Log(why)))?;
        if let Some(pinned) = pinned {
            extends(log.reader(), &origin, &verifiers, pinned)?;
        }
        let mut collection = Self {
            id,
            author,
            log,
            state: State::default(),
            others: Vec::new(),
            kind: PhantomData,
        };
        let pruned = collection.log.reader().checkpoint().pruned;
        collection.judged(roster, pruned.unwrap_or(0))?;
        if let Some(minimum) = pruned
            && !collection.state.statements.contains(&minimum)
        {
            return Err(Unopened::Refused(Refused::Unstated { minimum }));
        }
        Ok(collection)
    }

    /// Its identifier.
    #[must_use]
    pub fn id(&self) -> CollectionId {
        self.id
    }

    /// Its state: the records that stand, its generations, what was passed
    /// over.
    #[must_use]
    pub fn state(&self) -> &State {
        &self.state
    }

    /// The checkpoint this device verified last, as its signed note: what
    /// it holds, and opens the collection again against.
    #[must_use]
    pub fn pinned(&self) -> &str {
        self.log.reader().note()
    }

    /// Its log's head as this device verified it: what a batch of the
    /// person's own collection names it by ([`Collection::see`]).
    #[must_use]
    pub fn head(&self) -> Head {
        let checkpoint = self.log.reader().checkpoint();
        Head {
            size: checkpoint.size,
            root: checkpoint.root,
        }
    }

    /// That `other`, another collection of the person's this device opened,
    /// agrees with the newest head of it each device named in a batch here,
    /// in whichever batch named it: the person's own collection names the
    /// heads of their others (passwordmanagerdesign §4.4, review H4), so a
    /// server that shows two devices two histories of one of them is caught
    /// by either, and a later batch that names none of it frees nothing.
    ///
    /// # Errors
    ///
    /// [`Refused::Forked`], where the head a device named is not `other`'s
    /// tree at that size; [`Refused::Behind`], where it is beyond `other`'s
    /// size, so that `other` is opened again; [`Refused::Log`], where
    /// `other`'s tree at that size cannot be read.
    pub fn agrees<T: Store, D: Content, Q: Reached>(
        &self,
        other: &Collection<T, D, Q>,
    ) -> Result<(), Refused> {
        let reader = other.log.reader();
        let shown = reader.checkpoint().size;
        for (author, collection, head) in self.state.others() {
            if collection != other.id {
                continue;
            }
            if head.size > shown {
                return Err(Refused::Behind {
                    collection,
                    author,
                    seen: head.size,
                    shown,
                });
            }
            if reader.root(head.size).map_err(Refused::Log)? != head.root {
                return Err(Refused::Forked {
                    collection,
                    author,
                    size: head.size,
                });
            }
        }
        Ok(())
    }

    /// The heads of the person's other collections as this device last
    /// verified them, which every batch it writes from now on names: in
    /// the person's own collection alone (passwordmanagerdesign §4.4,
    /// review L17).
    pub fn see(&mut self, others: Vec<(CollectionId, Head)>) {
        self.others = others;
    }

    /// The record `record`'s content.
    ///
    /// # Errors
    ///
    /// [`Unread`], where no such record stands, this device holds no key
    /// of its generation, its key could not be derived, it does not open,
    /// or its content does not read.
    pub fn read(&self, record: RecordId) -> Result<C, Unread<C::Malformed>> {
        let live = self
            .state
            .live
            .get(&record)
            .ok_or(Unread::Absent { record })?;
        let generation = live.sealed.generation;
        let key = self
            .state
            .keys
            .get(&generation)
            .ok_or(Unread::Unheld { generation })?;
        let opened = record::open(key, self.id, live.author, live.index, &live.sealed)?;
        let bytes = opened?;
        C::read(live.sealed.kind, bytes.expose_secret())
            .map_err(|why| Unread::Content { record, why })
    }

    /// The collection's first generation of its key: made, wrapped to the
    /// roster's recipients and the person's recovery key, and appended.
    ///
    /// # Errors
    ///
    /// [`Unwritten`]; a collection that has a generation already is
    /// [`Unwritten::Moved`]'s to open again.
    pub fn begin(&mut self, roster: &impl Roster) -> Result<(), Unwritten> {
        if self.state.newest.is_some() {
            return Err(Unwritten::Moved);
        }
        let key = CollectionKey::drawn(Generation::FIRST)?;
        let entry = key.entry(self.id, roster)?;
        self.sealed_appended(roster, &key, vec![Entry::Keys(entry)], &[])
    }

    /// `changes` written as one append: each record sealed under the newest
    /// generation's key at the place its batch takes.
    ///
    /// # Errors
    ///
    /// [`Unwritten`]: [`Unwritten::Moved`] where another device appended
    /// first.
    pub fn write(
        &mut self,
        roster: &impl Roster,
        changes: &[Change<'_, C>],
    ) -> Result<(), Unwritten> {
        let generation = self.state.newest.ok_or(Unwritten::Unheld)?;
        let key = self
            .state
            .keys
            .get(&generation)
            .ok_or(Unwritten::Unheld)?
            .copied();
        let pending: Vec<Pending> = changes
            .iter()
            .map(|change| match change {
                Change::Put { record, content } => {
                    let mut bytes = Buffer::new();
                    content.write(&mut bytes);
                    Pending::Record {
                        record: *record,
                        kind: content.kind(),
                        bytes,
                    }
                }
                Change::Remove(record) => Pending::Removal(*record),
            })
            .collect();
        self.sealed_appended(roster, &key, Vec::new(), &pending)
    }

    /// Every record that stands sealed anew under a new generation of the
    /// collection's key -- wrapped to the roster's recipients and the
    /// person's recovery key -- and a pruning statement for everything
    /// before, as one append (personalsecrets' finding A16): what a
    /// re-root and a loss revocation do, so that a key that left opens no
    /// record that stands. The new generation's key entry comes first, the
    /// statement last.
    ///
    /// # Errors
    ///
    /// [`Unwritten`]: [`Unwritten::Unreadable`] for a record under a
    /// generation whose key this device does not hold,
    /// [`Unwritten::Derived`] where OpenSSL refused to derive a record's
    /// key, and [`Unwritten::Moved`] where another device appended first.
    pub fn reseal(&mut self, roster: &impl Roster) -> Result<(), Unwritten> {
        let generation = match self.state.newest {
            Some(newest) => newest.next().ok_or(Unwritten::Unheld)?,
            None => Generation::FIRST,
        };
        let mut pending = Vec::with_capacity(self.state.live.len() + 1);
        // Opened first, every one, so that nothing is appended where one
        // would be lost. A record that does not open under the key this
        // device holds of its generation opens nowhere -- its author sealed
        // it so -- and is removed; one under a key this device does not hold
        // leaves the reseal to a device that does. OpenSSL's refusal to
        // derive a record's key says nothing of the record: the reseal stops
        // there, and nothing is removed or appended.
        for (record, live) in &self.state.live {
            let key = self
                .state
                .keys
                .get(&live.sealed.generation)
                .ok_or(Unwritten::Unreadable { record: *record })?;
            pending.push(
                match record::open(key, self.id, live.author, live.index, &live.sealed)? {
                    Ok(bytes) => Pending::Record {
                        record: *record,
                        kind: live.sealed.kind,
                        bytes,
                    },
                    Err(record::Unopened) => Pending::Removal(*record),
                },
            );
        }
        pending.push(Pending::Pruning(self.log.reader().checkpoint().size));
        let key = CollectionKey::drawn(generation)?;
        let entry = key.entry(self.id, roster)?;
        self.sealed_appended(roster, &key, vec![Entry::Keys(entry)], &pending)
    }

    /// The collection's log pruned to the newest pruning statement that
    /// stands: the batches below it taken away, as atomos-ledger prunes
    /// ([`Log::prune`]); the minimum, where there is one.
    ///
    /// # Errors
    ///
    /// [`Unwritten::Log`], where the log did not prune.
    pub fn prune(&mut self) -> Result<Option<u64>, Unwritten> {
        let Some(minimum) = self.state.statement() else {
            return Ok(None);
        };
        self.log.prune(minimum).map_err(moved)?;
        Ok(Some(minimum))
    }

    /// Every generation's key that the person's recovery key holds, opened
    /// by their recovery code `code` for `scope`: what a device recovering
    /// the collection holds its keys by (23-credentialroster's recovery).
    /// How many it opened.
    pub fn recovered(
        &mut self,
        code: &atomos_recovery::Code<atomos_recovery::PersonalRecoveryCode>,
        scope: &atomos_recovery::Scope,
    ) -> usize {
        let mut opened = 0;
        for (generation, (_, entry)) in &self.state.entries {
            if self.state.keys.contains_key(generation) {
                continue;
            }
            if let Ok(key) = CollectionKey::recovered(self.id, entry, code, scope) {
                self.state.keys.insert(*generation, key);
                opened += 1;
            }
        }
        opened
    }

    /// The batches from `from` on, judged into the state.
    fn judged(&mut self, roster: &impl Roster, from: u64) -> Result<(), Refused> {
        let reader = self.log.reader();
        let judge = judge::Judge {
            collection: self.id,
            reach: R::REACH,
            device: self.author.id,
            holder: &self.author.holder,
            roster,
        };
        let batches = reader.entries(from).map_err(Refused::Log)?;
        for (index, bytes) in (from..).zip(&batches) {
            judge.batch(&mut self.state, index, bytes, |size| reader.root(size).ok())?;
        }
        Ok(())
    }

    /// `pending` sealed under `key` at their places after `first`, the
    /// entries that come before them, appended: as many batches as
    /// their length asks, each filled up to what one entry of the log
    /// holds, and each record sealed at the place of the batch it lands in.
    fn sealed_appended(
        &mut self,
        roster: &impl Roster,
        key: &CollectionKey,
        first: Vec<Entry>,
        pending: &[Pending],
    ) -> Result<(), Unwritten> {
        let start = self.log.reader().checkpoint().size;
        let signing = self.author.signing()?;
        let seen = self.seen(roster);
        let body = |index: u64, entries: Vec<Entry>| Body {
            collection: self.id,
            reach: R::REACH,
            index,
            author: self.author.id,
            seen: seen.clone(),
            entries,
        };
        let room = body(start, Vec::new()).room();
        let mut batches: Vec<Signed> = Vec::new();
        let mut current = first;
        let mut taken: usize = current.iter().map(crate::batch::length).sum();
        for next in pending {
            let index = start + batches.len() as u64;
            let mut entry = next.sealed(key, self.id, self.author.id, index)?;
            let length = crate::batch::length(&entry);
            if taken + length > room && !current.is_empty() {
                batches.push(Signed::new(
                    &body(index, std::mem::take(&mut current)),
                    &signing,
                )?);
                entry = next.sealed(key, self.id, self.author.id, index + 1)?;
                taken = 0;
            }
            taken += crate::batch::length(&entry);
            current.push(entry);
        }
        let index = start + batches.len() as u64;
        batches.push(Signed::new(&body(index, current), &signing)?);
        let leaves: Vec<Vec<u8>> = batches.iter().map(Signed::bytes).collect();
        self.append(roster, &leaves, start)
    }

    /// `leaves` appended from `start`, and judged.
    fn append(
        &mut self,
        roster: &impl Roster,
        leaves: &[Vec<u8>],
        start: u64,
    ) -> Result<(), Unwritten> {
        let borrowed: Vec<&[u8]> = leaves.iter().map(Vec::as_slice).collect();
        self.log.append(&borrowed, None).map_err(moved)?;
        self.judged(roster, start)?;
        Ok(())
    }

    /// What this device saw, as a batch it writes names it.
    fn seen(&self, roster: &impl Roster) -> Seen {
        let head = self.log.reader().checkpoint();
        Seen {
            collection: Head {
                size: head.size,
                root: head.root,
            },
            roster: roster.head(),
            others: self.others.clone(),
        }
    }
}

impl<S: Store, C: Content> Collection<S, C, Synchronised> {
    /// The batches from `from` on and the checkpoint that covers them: what
    /// the transport hands the person's other devices and Identity. A
    /// [`Local`] collection has no such function.
    ///
    /// # Errors
    ///
    /// [`Refused::Log`], where the log does not hold them.
    pub fn offered(&self, from: u64) -> Result<Offer, Refused> {
        let reader = self.log.reader();
        Ok(Offer {
            note: reader.note().to_owned(),
            batches: reader.entries(from).map_err(Refused::Log)?,
        })
    }
}

/// A record waiting for its seal at the place its batch takes, a removal,
/// or a pruning statement -- a reseal's, last.
enum Pending {
    /// A record's content.
    Record {
        record: RecordId,
        kind: RecordKind,
        bytes: Buffer,
    },
    /// A record removed.
    Removal(RecordId),
    /// A pruning statement of its minimum.
    Pruning(u64),
}

impl Pending {
    /// Its entry at `index`, sealed under `key` where it is a record.
    fn sealed(
        &self,
        key: &CollectionKey,
        collection: CollectionId,
        author: DeviceId,
        index: u64,
    ) -> Result<Entry, Unwritten> {
        match self {
            Self::Record {
                record,
                kind,
                bytes,
            } => {
                let place = Place {
                    collection,
                    record: *record,
                    kind: *kind,
                    author,
                    index,
                };
                Ok(Entry::Record(record::seal(
                    key,
                    &place,
                    bytes.expose_secret(),
                )?))
            }
            Self::Removal(record) => Ok(Entry::Removal(*record)),
            Self::Pruning(minimum) => Ok(Entry::Pruning { minimum: *minimum }),
        }
    }
}

/// The checkpoint verifiers of the roster's devices.
///
/// The ledger refuses none of them: a device's name is `device-` and its
/// identifier's hexadecimal, never empty and holding no whitespace and no
/// plus, as `atomos_ledger::note::named` requires; and its
/// key is a composite [`PublicKey`](atomos_cryptography::signature::PublicKey)
/// already read, whose own bytes the ledger reads back whole. The
/// keys test `every_device_s_name_and_key_make_a_checkpoint_verifier` holds
/// both over any identifier and key.
fn verifiers(roster: &impl Roster) -> Result<Vec<Verifier>, Unopened> {
    roster
        .devices()
        .iter()
        .map(|device| Verifier::composite(&device.id.name(), &device.signing))
        .collect::<Result<_, _>>()
        .map_err(Unopened::Roster)
}

/// That the log `reader` holds extends the checkpoint `pinned` this device
/// held of it.
fn extends<S: Store>(
    reader: &Reader<S>,
    origin: &str,
    verifiers: &[Verifier],
    pinned: &str,
) -> Result<(), Refused> {
    let held = checkpoint::verified(pinned, origin, verifiers)
        .map_err(|why| Refused::Log(log::Error::Head(why)))?;
    let shown = reader.checkpoint();
    if shown.size < held.size {
        return Err(Refused::Rollback {
            held: held.size,
            shown: shown.size,
        });
    }
    let fork = || Refused::Fork {
        held: held.size,
        kept: pinned.to_owned(),
        shown: reader.note().to_owned(),
    };
    if held.size == 0 {
        return Ok(());
    }
    if held.size == shown.size {
        return if held.root == shown.root {
            Ok(())
        } else {
            Err(fork())
        };
    }
    let consistency = reader
        .consistency(held.size, shown.size)
        .map_err(|_| fork())?;
    proof::verify_consistency(held.size, shown.size, &held.root, &shown.root, &consistency)
        .map_err(|_| fork())
}

/// A log's refusal to append, [`Unwritten::Moved`] where another writer
/// moved its head.
fn moved(why: log::Error) -> Unwritten {
    match why {
        log::Error::Moved => Unwritten::Moved,
        why => Unwritten::Log(why),
    }
}
