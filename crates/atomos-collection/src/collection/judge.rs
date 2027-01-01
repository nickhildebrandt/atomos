// SPDX-License-Identifier: Apache-2.0

//! A collection's state as its batches make it, each batch judged at its
//! place: what devices signed taken, what they did not refused as an
//! attack, and what a device signed but may not do passed over and kept
//! (passwordmanagerdesign §4.4 and its second pass N6).

use std::collections::{BTreeMap, BTreeSet};

use atomos_cryptography::hpke::PrivateKey;
use atomos_ledger::hash::Hash;

use crate::batch::{Entry, Keys, Malformed, Reach, Sealed, Signed};
use crate::id::{CollectionId, DeviceId, Generation, Head, RecordId};
use crate::key::{self, CollectionKey};
use crate::roster::{Act, Roster};

/// A record as it stands: its newest seal, who wrote it and where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Live {
    /// Its newest seal.
    pub sealed: Sealed,
    /// The device that wrote it.
    pub author: DeviceId,
    /// The place of the batch it stands in.
    pub index: u64,
}

/// What a device signed and may not do, or what does not open: passed
/// over, the collection going on past it, and kept to be shown with its
/// author.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    /// The place of its batch.
    pub index: u64,
    /// The device that signed it.
    pub author: DeviceId,
    /// Why it was passed over.
    pub why: Passed,
}

atomos_error::error! {
    /// Why a signed entry was passed over.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Passed {
        /// The batch's entries do not read: a suite not on the list among
        /// them.
        #[error("the batch's entries do not read")]
        Malformed(#[source] Malformed),
        /// The roster does not let its author do it.
        #[error("the roster does not let its author write a {act:?} entry")]
        Role {
            /// What the entry does.
            act: Act,
        },
        /// A generation that is neither the newest nor the one after it.
        #[error("generation {generation} does not follow the collection's newest")]
        Generation {
            /// The generation it names.
            generation: Generation,
        },
        /// A generation's key this device opened is not the one it commits to,
        /// or its wrap to this device does not open: this device's alone, as
        /// the keys it holds are, where every other judgement is every
        /// device's.
        #[error("generation {generation}'s key does not hold")]
        Key {
            /// The generation.
            generation: Generation,
            /// Why.
            #[source]
            why: key::Unopened,
        },
        /// A record sealed under another generation than the newest.
        #[error("record {record} is sealed under a generation that is not the newest")]
        Stale {
            /// The record.
            record: RecordId,
        },
        /// A pruning statement that would take away what still stands: a live
        /// record, or a key a live record is sealed under, below its minimum.
        #[error("a statement would prune below {minimum} what still stands")]
        Pruning {
            /// The minimum it states.
            minimum: u64,
        },
    }
}

atomos_error::error! {
    /// The log or a batch is not what the roster's devices wrote: the server,
    /// or whoever changed what it keeps, did it. Nothing of it is taken, and it
    /// is said on every device as an attack (passwordmanagerdesign §4.4).
    #[derive(Debug)]
    pub enum Refused {
        /// The collection's log does not hold: its head is no checkpoint of a
        /// device of the roster, or what it covers does not hash to it.
        #[error("the collection's log does not hold")]
        Log(#[source] atomos_ledger::log::Error),
        /// The log is shorter than the checkpoint this device holds of it.
        #[error(
            "the collection's log holds {shown} batches, and this device verified {held}: a log put \
             back is refused"
        )]
        Rollback {
            /// How many this device verified.
            held: u64,
            /// How many the log shown holds.
            shown: u64,
        },
        /// The log does not extend the checkpoint this device holds: two
        /// histories after one head, each signed by a device -- the two signed
        /// notes are the proof.
        #[error("the collection's log does not extend the {held} batches this device verified: a fork")]
        Fork {
            /// How many this device verified.
            held: u64,
            /// The checkpoint this device holds, as a signed note.
            kept: String,
            /// The checkpoint shown, as a signed note.
            shown: String,
        },
        /// A batch that does not read.
        #[error("batch {index} of the collection is no batch")]
        Malformed {
            /// Its place.
            index: u64,
            /// Why.
            #[source]
            why: Malformed,
        },
        /// A batch of another collection or reach, or that names another place.
        #[error("batch {index} is written for another collection, reach or place")]
        Misplaced {
            /// Its place.
            index: u64,
        },
        /// A batch whose author the roster does not know.
        #[error("batch {index} names {author}, which the roster does not know")]
        Unknown {
            /// Its place.
            index: u64,
            /// The author it names.
            author: DeviceId,
        },
        /// A batch its author's key did not sign.
        #[error("batch {index} is not signed by its author's key")]
        Forged {
            /// Its place.
            index: u64,
        },
        /// A batch whose author saw a log that is not this one's beginning.
        #[error("batch {index}'s author saw another log than the one it stands in")]
        Moved {
            /// Its place.
            index: u64,
        },
        /// The log is pruned to a minimum no device's statement names.
        #[error("the collection's log is pruned below {minimum}, which no statement names")]
        Unstated {
            /// The minimum its head names.
            minimum: u64,
        },
        /// Another collection of the person's, as this device holds it, is not
        /// the one a device of the roster saw of it at a size it holds: the
        /// server shows the two devices two histories of it (review H4, the
        /// person's own collection).
        #[error(
            "the collection {collection} this device holds is not the one {author} saw at {size} \
             batches: a fork"
        )]
        Forked {
            /// The other collection.
            collection: CollectionId,
            /// The device whose batch named its head.
            author: DeviceId,
            /// The size of the head it named.
            size: u64,
        },
        /// Another collection of the person's, as this device holds it, is
        /// shorter than a device of the roster saw it: what this device was
        /// shown of it is behind, and it opens that collection again -- a server
        /// that keeps showing it so withholds it.
        #[error(
            "the collection {collection} this device holds has {shown} batches, and {author} saw \
             {seen}: what it was shown is behind"
        )]
        Behind {
            /// The other collection.
            collection: CollectionId,
            /// The device whose batch named its head.
            author: DeviceId,
            /// How many batches that device saw.
            seen: u64,
            /// How many this device holds.
            shown: u64,
        },
    }
}

/// A collection's state: its records, its keys' generations, what was
/// passed over, and the pruning statements that stand.
#[derive(Debug, Default)]
pub struct State {
    pub(super) live: BTreeMap<RecordId, Live>,
    pub(super) keys: BTreeMap<Generation, CollectionKey>,
    /// Each generation's first key entry, and its place.
    pub(super) entries: BTreeMap<Generation, (u64, Keys)>,
    pub(super) newest: Option<Generation>,
    pub(super) skipped: Vec<Skipped>,
    pub(super) statements: BTreeSet<u64>,
    /// The newest head of each other collection each author named: a
    /// batch that names none of a collection leaves its author's earlier
    /// head of it standing.
    pub(super) others: BTreeMap<(DeviceId, CollectionId), Head>,
}

impl State {
    /// The records that stand, by their identifiers.
    pub fn records(&self) -> impl Iterator<Item = (&RecordId, &Live)> {
        self.live.iter()
    }

    /// The newest generation of the collection's key, where there is one.
    #[must_use]
    pub fn generation(&self) -> Option<Generation> {
        self.newest
    }

    /// Whether this device holds the key of `generation`.
    #[must_use]
    pub fn holds(&self, generation: Generation) -> bool {
        self.keys.contains_key(&generation)
    }

    /// What was passed over, in order.
    #[must_use]
    pub fn skipped(&self) -> &[Skipped] {
        &self.skipped
    }

    /// The newest head of each of the person's other collections each
    /// device named: what [`super::Collection::agrees`] holds another
    /// collection this device opened to.
    pub fn others(&self) -> impl Iterator<Item = (DeviceId, CollectionId, Head)> + '_ {
        self.others
            .iter()
            .map(|((author, collection), head)| (*author, *collection, *head))
    }

    /// The newest pruning statement's minimum that stands.
    #[must_use]
    pub fn statement(&self) -> Option<u64> {
        self.statements.last().copied()
    }
}

/// Who judges: the collection, its reach, the device and its key pair.
pub(super) struct Judge<'a, R: Roster> {
    pub(super) collection: CollectionId,
    pub(super) reach: Reach,
    pub(super) device: DeviceId,
    pub(super) holder: &'a PrivateKey,
    pub(super) roster: &'a R,
}

impl<R: Roster> Judge<'_, R> {
    /// The batch `bytes` at `index`, judged into `state`, the log's tree
    /// at the size its author saw being `root`'s.
    pub(super) fn batch(
        &self,
        state: &mut State,
        index: u64,
        bytes: &[u8],
        root: impl FnOnce(u64) -> Option<Hash>,
    ) -> Result<(), Refused> {
        let signed = Signed::read(bytes).map_err(|why| Refused::Malformed { index, why })?;
        let header = signed.header();
        if header.collection != self.collection
            || header.reach != self.reach
            || header.index != index
        {
            return Err(Refused::Misplaced { index });
        }
        let author = header.author;
        let device = self
            .roster
            .device(&author)
            .ok_or(Refused::Unknown { index, author })?;
        if !signed.verify(&device.signing) {
            return Err(Refused::Forged { index });
        }
        let seen = header.seen.collection;
        if seen.size > index || root(seen.size) != Some(seen.root) {
            return Err(Refused::Moved { index });
        }
        for (collection, head) in &header.seen.others {
            state.others.insert((author, *collection), *head);
        }
        let entries = match signed.entries() {
            Ok(entries) => entries,
            Err(why) => {
                state.skipped.push(Skipped {
                    index,
                    author,
                    why: Passed::Malformed(why),
                });
                return Ok(());
            }
        };
        for entry in entries {
            let act = entry.act();
            let judged = if self.roster.admits(&author, act, &header.seen.roster) {
                self.entry(state, index, author, entry)
            } else {
                Err(Passed::Role { act })
            };
            if let Err(why) = judged {
                state.skipped.push(Skipped { index, author, why });
            }
        }
        Ok(())
    }

    /// `entry` of the batch at `index` by `author`, taken into `state`.
    fn entry(
        &self,
        state: &mut State,
        index: u64,
        author: DeviceId,
        entry: Entry,
    ) -> Result<(), Passed> {
        match entry {
            Entry::Keys(keys) => self.keys(state, index, keys),
            Entry::Record(sealed) => {
                if Some(sealed.generation) != state.newest {
                    return Err(Passed::Stale {
                        record: sealed.record,
                    });
                }
                // Taken whether or not this device holds the key to open it,
                // so that every device holds the same records: one that does
                // not open is said where it is read, and a reseal removes it.
                state.live.insert(
                    sealed.record,
                    Live {
                        sealed,
                        author,
                        index,
                    },
                );
                Ok(())
            }
            Entry::Removal(record) => {
                state.live.remove(&record);
                Ok(())
            }
            Entry::Pruning { minimum } => {
                let stands = |generation: &Generation| {
                    state
                        .entries
                        .get(generation)
                        .is_some_and(|(at, _)| *at >= minimum)
                };
                let kept = minimum <= index
                    && state
                        .live
                        .values()
                        .all(|live| live.index >= minimum && stands(&live.sealed.generation))
                    && state.newest.as_ref().is_none_or(stands);
                if !kept {
                    return Err(Passed::Pruning { minimum });
                }
                state.statements.insert(minimum);
                Ok(())
            }
        }
    }

    /// A generation's key entry at `index`, taken into `state`: the key
    /// this device opens of it held to its commitment, and to the key it
    /// holds of that generation already.
    fn keys(&self, state: &mut State, index: u64, keys: Keys) -> Result<(), Passed> {
        let generation = keys.generation;
        let follows = match state.newest {
            None => true,
            Some(newest) => generation == newest || newest.next() == Some(generation),
        };
        if !follows {
            return Err(Passed::Generation { generation });
        }
        // The generation follows whatever this device makes of its key, so
        // that every device holds the same records and generations; what it
        // could not open is passed over and kept.
        let opened = CollectionKey::opened(self.collection, &keys, self.device, self.holder);
        // A later entry of a generation -- its key wrapped to a device that
        // joined -- holds the key the first entry commits to, or no key is
        // taken of it.
        let first = state.entries.get(&generation).map(|(_, first)| first);
        let failed = match (opened, state.keys.get(&generation)) {
            (Ok(opened), Some(held)) => {
                (!same(&opened, held)).then_some(key::Unopened::Uncommitted)
            }
            (Ok(opened), None) if first.is_some_and(|first| !committed(first, &opened)) => {
                Some(key::Unopened::Uncommitted)
            }
            (Ok(opened), None) => {
                state.keys.insert(generation, opened);
                None
            }
            (Err(key::Unopened::NotWrapped), Some(held)) => {
                (!committed(&keys, held)).then_some(key::Unopened::Uncommitted)
            }
            (Err(key::Unopened::NotWrapped), None) => None,
            (Err(why), _) => Some(why),
        };
        state.entries.entry(generation).or_insert((index, keys));
        state.newest = Some(generation);
        failed.map_or(Ok(()), |why| Err(Passed::Key { generation, why }))
    }
}

/// Whether `entry` commits to `key`.
fn committed(entry: &Keys, key: &CollectionKey) -> bool {
    let wraps = entry.wraps.iter().map(|wrap| &wrap.wrapped.bytes()[..]);
    entry.commitment.holds(key.key(), wraps).unwrap_or(false)
}

/// Whether two keys of one generation are the same key.
fn same(one: &CollectionKey, other: &CollectionKey) -> bool {
    atomos_cryptography::secret::equal(one.key().expose_secret(), other.key().expose_secret())
}
