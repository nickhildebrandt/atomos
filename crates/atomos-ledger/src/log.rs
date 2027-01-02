// SPDX-License-Identifier: Apache-2.0

//! A log: its entries and tree in a [`Store`], its head a checkpoint its
//! [`Signer`] signed, moved by compare and swap.
//!
//! **An append** writes every bundle and tile the grown tree adds --
//! durably, each before the next -- and only then swaps the head from the
//! checkpoint it read to the one it signed over the new tree. A reader therefore never meets a
//! checkpoint whose tiles are not there; a writer cut off anywhere before
//! the swap leaves the head it found, whole and valid, and tiles beyond it
//! that no checkpoint covers. The next append finds those where it writes
//! its own and replaces them: a tile's path names one content once a head
//! covers it, and before that it is no part of the log (ms-refinement §1.3:
//! "files beyond the head are garbage, never truth"). Many entries are one
//! append, one signature and one swap: a journal's round of a second's
//! entries costs one checkpoint, not one for each.
//!
//! **Its anchor.** An append is handed the anchor's counter as it was read
//! before it, where the caller anchors this pass: the checkpoint records
//! the count it asks for, or keeps the last one, as [`anchor::kept`] says
//! -- so that a log anchored once a boot, as a journal's is, reads the
//! counter once a boot and appends many times between. A log behind its
//! counter -- put back, cut, the TPM cleared -- takes no append: its writer
//! begins it anew ([`Log::begin_anew`]), the cause the first entry after,
//! as the velocity brake's epoch is.
//!
//! **Pruning** removes the bundles and leaf tiles of a range below a
//! minimum index, as tlog-tiles allows, the minimum signed in the head
//! first (`pruned`): the leaves stay in the tree -- the tiles above hold
//! them -- so every root, every proof for a leaf at or above the minimum
//! and every consistency proof between sizes at or above it can still be
//! made, and a bundle or leaf tile gone above the minimum is lost, never
//! taken for pruned. Retention removes entries, never leaves.
//!
//! **One partial form a tile.** An append takes away the partial forms it
//! made needless once its head is in place: every one of a tile it filled,
//! and every one narrower than the one it wrote of a tile it left partial --
//! so that a log whose passes each append a few entries keeps one form of
//! its open tile, not one a pass, each holding every entry before it.
//!
//! **A reader beside the writer** holds a head the writer has since moved
//! on from: a partial tile that head names, taken away once a wider form of
//! it was written, it reads as that form's prefix -- the full tile's, as
//! tlog-tiles' clients do, or a wider partial form's.

use std::collections::{BTreeMap, BTreeSet};
use std::io;

use crate::{
    anchor::{self, Asked, Reading},
    bundle,
    checkpoint::{self, Checkpoint},
    decimal,
    hash::{self, Hash, SIZE},
    key::{self, Refused, Signer, Verifier},
    note,
    proof::{self, Made, Subtrees},
    store::{Created, HEAD, Store, Swapped},
    tile::{self, HEIGHT, LEVELS, Level, Tile, WIDTH},
};

atomos_error::error! {
    /// Why a log could not be opened, appended to or read.
    #[derive(Debug)]
    pub enum Error {
        /// The store failed.
        #[error("the log's store failed")]
        Store(#[from] io::Error),
        /// The origin cannot name a log.
        #[error("{origin:?} cannot name a log: it is empty or holds a space or a plus")]
        Origin {
            /// The origin.
            origin: String,
        },
        /// The signer's key is none a reader can check.
        #[error("the log's signer has no key a reader can check")]
        Key(#[source] key::Error),
        /// The head is not the log's own checkpoint.
        #[error("the log's head is no checkpoint its signer signed")]
        Head(#[source] checkpoint::Error),
        /// The head is not text.
        #[error("the log's head is not UTF-8")]
        Text,
        /// The signer did not sign.
        #[error("the log's checkpoint was not signed")]
        Signed(#[source] Refused),
        /// The head moved under the writer: another writer appended, or the
        /// writer's own swap failed after its rename. The log reopened goes on
        /// from the head the store holds.
        #[error("the log's head moved under its writer, as another writer appended")]
        Moved,
        /// An entry is longer than a bundle holds.
        #[error("an entry cannot be appended")]
        Entry(#[source] bundle::Error),
        /// A key the tree needs is not in the store.
        #[error("{key} is not in the log's store: pruned, or lost")]
        Absent {
            /// The key.
            key: String,
        },
        /// A tile does not read.
        #[error("{key} in the log's store is no tile")]
        Tile {
            /// The key.
            key: String,
            /// Why.
            #[source]
            cause: tile::Error,
        },
        /// A bundle does not read.
        #[error("{key} in the log's store is no bundle")]
        Bundle {
            /// The key.
            key: String,
            /// Why.
            #[source]
            cause: bundle::Error,
        },
        /// A tile or bundle holds another count than its path says.
        #[error("{key} holds {found}, and its path says {expected}")]
        Width {
            /// The key.
            key: String,
            /// How many it holds.
            found: usize,
            /// How many its path says.
            expected: u16,
        },
        /// What the store holds does not hash to the tree the head signs.
        #[error("{key} does not hash to the tree the log's head signs")]
        Mismatch {
            /// The key whose content does not hash to what is above it.
            key: String,
        },
        /// A position or size beyond the log.
        #[error("the log has {size} leaves, and {asked} is beyond them")]
        Beyond {
            /// What was asked.
            asked: u64,
            /// The log's size.
            size: u64,
        },
        /// The sizes take no proof.
        #[error("no proof of those sizes")]
        Proof(#[source] proof::Error),
        /// More entries than one append takes.
        #[error("an append of {entries} entries is more than the {MOST} one append takes")]
        Batch {
            /// How many were handed.
            entries: usize,
        },
        /// The log is behind its anchor's counter, and the append does not
        /// begin it anew.
        #[error("the log's entries were not appended")]
        Behind(#[from] anchor::Behind),
        /// A log begun anew with no entry that says why.
        #[error("a log is begun anew only with an entry that says why")]
        Cause,
        /// The entries were appended and the head moved, and the partial tiles
        /// they made needless were not taken away: tlog-tiles lets them lie
        /// beside the full tile, and the writer takes them away before its
        /// next append or prune, or at its next opening. Appending them again
        /// would append them twice.
        #[error("the log's entries were appended, and the partial tiles they made needless were left")]
        Untidied(#[source] io::Error),
    }
}

impl From<Made<Error>> for Error {
    fn from(made: Made<Error>) -> Self {
        match made {
            Made::Proof(error) => Self::Proof(error),
            Made::Source(error) => error,
        }
    }
}

/// What [`Reader::verify`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verified {
    /// The leaves whose entries are in the store and hash to the tree.
    pub entries: u64,
    /// The leaves below the minimum the head signs whose bundle or leaf
    /// tile was pruned.
    pub pruned: u64,
}

/// A log as a reader meets it: its head, a checkpoint by a key the reader
/// trusts, and the entries and tree that head covers.
#[derive(Debug)]
pub struct Reader<S: Store> {
    store: S,
    head: Checkpoint,
    note: String,
}

impl<S: Store> Reader<S> {
    /// The log `origin` in `store`, its head held to the keys `trusted`.
    ///
    /// # Errors
    ///
    /// [`Error::Origin`] where `origin` names no log, [`Error::Absent`]
    /// where the store holds no head, [`Error::Text`] and [`Error::Head`]
    /// where the head is not a trusted key's checkpoint of `origin`, and
    /// [`Error::Store`].
    pub fn open(store: S, origin: &str, trusted: &[Verifier]) -> Result<Self, Error> {
        named(origin)?;
        let bytes = store.head()?.ok_or_else(|| Error::Absent {
            key: HEAD.to_owned(),
        })?;
        Self::held(store, origin, trusted, bytes)
    }

    /// The log in `store`, its head read and held to no key: what a reader
    /// without the keys a log is trusted by can still check -- that every
    /// entry and tile it reads is the tree its head names -- and never whose
    /// the log is, nor that its head is any checkpoint a writer signed. A
    /// reader that has the keys opens it by [`Reader::open`].
    ///
    /// # Errors
    ///
    /// [`Error::Absent`] where the store holds no head, [`Error::Text`] and
    /// [`Error::Head`] where the head is no checkpoint's signed note, and
    /// [`Error::Store`].
    pub fn unsigned(store: S) -> Result<Self, Error> {
        let bytes = store.head()?.ok_or_else(|| Error::Absent {
            key: HEAD.to_owned(),
        })?;
        let note = String::from_utf8(bytes).map_err(|_| Error::Text)?;
        let read = note::read(&note)
            .map_err(checkpoint::Error::Note)
            .map_err(Error::Head)?;
        let head = checkpoint::read(&read.text).map_err(Error::Head)?;
        Ok(Self { store, head, note })
    }

    /// The log whose head is `bytes`, held to the keys `trusted`.
    fn held(store: S, origin: &str, trusted: &[Verifier], bytes: Vec<u8>) -> Result<Self, Error> {
        let note = String::from_utf8(bytes).map_err(|_| Error::Text)?;
        let head = checkpoint::verified(&note, origin, trusted).map_err(Error::Head)?;
        Ok(Self { store, head, note })
    }

    /// Its head.
    #[must_use]
    pub fn checkpoint(&self) -> &Checkpoint {
        &self.head
    }

    /// Its head as the signed note readers fetch.
    #[must_use]
    pub fn note(&self) -> &str {
        &self.note
    }

    /// Whether the log is behind its anchor's counter, `reading`, as
    /// [`anchor::behind`] says.
    #[must_use]
    pub fn behind(&self, reading: Reading) -> bool {
        anchor::behind(self.head.anchored, reading)
    }

    /// The entry at `index`, proven in the tree the head signs: its leaf's
    /// inclusion, made from the stored tiles, verified against the head's
    /// root.
    ///
    /// # Errors
    ///
    /// [`Error::Beyond`] where it is not in the log, [`Error::Absent`] where
    /// its bundle or a tile of its proof was pruned or lost,
    /// [`Error::Mismatch`] where the entry is not the one the head signs,
    /// and [`Error::Bundle`], [`Error::Width`] or [`Error::Tile`] where a
    /// bundle or tile does not read.
    pub fn entry(&self, index: u64) -> Result<Vec<u8>, Error> {
        let size = self.head.size;
        let beyond = || Error::Beyond { asked: index, size };
        if index >= size {
            return Err(beyond());
        }
        let tile = Tile::of(Level::Entries, index / WIDTH, size).ok_or_else(beyond)?;
        let bytes = read(&self.store, &EMPTY, tile)?;
        let place = usize::try_from(index % WIDTH).unwrap_or(usize::MAX);
        let entry = entries(tile, &bytes)?
            .get(place)
            .map(|entry| entry.to_vec())
            .ok_or_else(beyond)?;
        let proof = proof::inclusion(&self.view(), index, size)?;
        proof::verify_inclusion(index, size, &hash::leaf(&entry), &proof, &self.head.root)
            .map_err(|_| Error::Mismatch { key: tile.path() })?;
        Ok(entry)
    }

    /// The root of the tree of the log's first `size` leaves.
    ///
    /// # Errors
    ///
    /// [`Error::Beyond`] where `size` exceeds the log's, and the errors of
    /// reading its tiles.
    pub fn root(&self, size: u64) -> Result<Hash, Error> {
        self.within(size)?;
        proof::range(&self.view(), 0, size)
    }

    /// The proof that leaf `index` is in the tree of `size` leaves.
    ///
    /// # Errors
    ///
    /// [`Error::Beyond`] where `size` exceeds the log's, [`Error::Proof`]
    /// where the leaf is not in that tree, and the errors of reading its
    /// tiles.
    pub fn inclusion(&self, index: u64, size: u64) -> Result<Vec<Hash>, Error> {
        self.within(size)?;
        Ok(proof::inclusion(&self.view(), index, size)?)
    }

    /// The proof that the tree of `first` leaves is a prefix of the tree of
    /// `second`.
    ///
    /// # Errors
    ///
    /// [`Error::Beyond`] where `second` exceeds the log's size,
    /// [`Error::Proof`] where `first` is nought or exceeds `second`, and the
    /// errors of reading its tiles.
    pub fn consistency(&self, first: u64, second: u64) -> Result<Vec<Hash>, Error> {
        self.within(second)?;
        Ok(proof::consistency(&self.view(), first, second)?)
    }

    /// Every tile and bundle the log's head covers held to it: each
    /// bundle's entries hashed to its leaf tile, each full tile hashed to
    /// its hash in the tile above -- each tile above read once -- and the
    /// root of the tiles to the head's. Below the minimum the head signs
    /// as pruned, a bundle or leaf tile gone is counted, a leaf tile left
    /// still held to the tile above; above it, one gone is lost.
    ///
    /// # Errors
    ///
    /// [`Error::Mismatch`] where what is stored does not hash to the tree
    /// the head signs, [`Error::Absent`] where a tile or bundle the head
    /// needs is gone, and the errors of reading tiles and bundles.
    pub fn verify(&self) -> Result<Verified, Error> {
        self.walked(None).map(|(verified, _)| verified)
    }

    /// Every entry at and above `from`, in order, the log held whole as
    /// [`Reader::verify`] holds it: each bundle read once, and its entries
    /// handed out as the bytes that hashed to its leaves.
    ///
    /// # Errors
    ///
    /// [`Error::Beyond`] where `from` exceeds the log's size,
    /// [`Error::Absent`] where a bundle at or above it was pruned or lost,
    /// and [`Reader::verify`]'s.
    pub fn entries(&self, from: u64) -> Result<Vec<Vec<u8>>, Error> {
        self.within(from)?;
        self.walked(Some(from)).map(|(_, entries)| entries)
    }

    /// What [`Reader::verify`] finds, and the entries at and above `from`
    /// where it is asked for them.
    fn walked(&self, from: Option<u64>) -> Result<(Verified, Vec<Vec<u8>>), Error> {
        let size = self.head.size;
        let mut handed = Vec::new();
        // The tiles wholly below the minimum, which pruning took away.
        let below = self.head.pruned.unwrap_or(0) / WIDTH;
        // Those of them no entry is asked of: each gone is pruned, so only
        // those the store still holds are read, found by listing it -- never
        // looked for one by one, as a head may sign a minimum of any size.
        let unasked = below.min(from.map_or(u64::MAX, |from| from / WIDTH));
        let kept = kept_below(&self.store, unasked)?;
        let view = self.view();
        let gone = unasked - u64::try_from(kept.len()).unwrap_or(u64::MAX);
        let mut verified = Verified {
            entries: 0,
            pruned: gone * WIDTH,
        };
        let mut leafless = BTreeSet::new();
        let walk = kept.iter().copied().chain(unasked..);
        for tile in walk.map_while(|index| Tile::of(Level::Entries, index, size)) {
            let leaves = Tile {
                level: Level::Hashes(0),
                ..tile
            };
            let width = u64::from(tile.width);
            let pruned = tile.index < below;
            // Whether the tile holds an entry asked for: it ends above
            // `from`, as its index says without its end's overflow.
            let asked = from.is_some_and(|from| tile.index >= from / WIDTH);
            match (fetched(&self.store, tile)?, fetched(&self.store, leaves)?) {
                (Some(bytes), Some(_)) => {
                    view.leaves(tile, &bytes)?;
                    verified.entries += width;
                    if let Some(from) = from.filter(|_| asked) {
                        let first = tile.index * WIDTH;
                        handed.extend(
                            entries(tile, &bytes)?
                                .into_iter()
                                .zip(first..)
                                .filter(|(_, index)| *index >= from)
                                .map(|(entry, _)| entry.to_vec()),
                        );
                    }
                }
                (None, _) if asked => return Err(Error::Absent { key: tile.path() }),
                (Some(_), None) if asked => return Err(Error::Absent { key: leaves.path() }),
                (_, None) if pruned => {
                    leafless.insert(tile.index);
                    verified.pruned += width;
                }
                (None, Some(_)) if pruned => verified.pruned += width,
                (None, _) => return Err(Error::Absent { key: tile.path() }),
                (Some(_), None) => return Err(Error::Absent { key: leaves.path() }),
            }
        }
        for level in 0..LEVELS {
            let above = Level::Hashes(level + 1);
            for parent in (0..).map_while(|index| Tile::of(above, index, size)) {
                let held = view.hashes(above, parent.index)?;
                for (index, hash) in (parent.index * WIDTH..).zip(&held) {
                    // A pruned leaf tile is gone; the tile above holds it.
                    let gone = index < unasked && !kept.contains(&index);
                    if level == 0 && (gone || leafless.contains(&index)) {
                        continue;
                    }
                    if *hash != climbed(&view.hashes(Level::Hashes(level), index)?) {
                        let below = Tile {
                            level: Level::Hashes(level),
                            index,
                            width: 256,
                        };
                        return Err(Error::Mismatch { key: below.path() });
                    }
                }
            }
        }
        self.rooted(&view)?;
        Ok((verified, handed))
    }

    /// The root of the tree `view` holds held to the head's.
    fn rooted(&self, view: &View<'_, S>) -> Result<(), Error> {
        if proof::range(view, 0, self.head.size)? != self.head.root {
            return Err(Error::Mismatch {
                key: HEAD.to_owned(),
            });
        }
        Ok(())
    }

    /// `size` within the log.
    fn within(&self, size: u64) -> Result<(), Error> {
        if size > self.head.size {
            return Err(Error::Beyond {
                asked: size,
                size: self.head.size,
            });
        }
        Ok(())
    }

    /// The tree as its head covers it.
    fn view(&self) -> View<'_, S> {
        View {
            store: &self.store,
            pending: &EMPTY,
            size: self.head.size,
        }
    }
}

/// The most entries one append takes: a thousand tiles, one group of
/// tlog-tiles' paths, so that the partial tiles a tidy cut off left lie in
/// the two groups [`Log::open`] lists.
pub const MOST: usize = 256_000;

/// A log, opened by its writer.
#[derive(Debug)]
pub struct Log<S: Store, G: Signer> {
    reader: Reader<S>,
    signer: G,
    /// The full tiles whose partial forms the last append has not yet
    /// taken away.
    untidied: Vec<Tile>,
}

impl<S: Store, G: Signer> Log<S, G> {
    /// The log `origin` in `store`, signed by `signer`: its head read and
    /// held to the signer's key, or -- where the store holds none -- begun,
    /// the empty tree's checkpoint swapped in.
    ///
    /// # Errors
    ///
    /// [`Error::Origin`] where `origin` names no log, [`Error::Key`] where
    /// the signer's key is none a reader checks, [`Error::Text`] and
    /// [`Error::Head`] where the head is not the signer's checkpoint of
    /// `origin`, [`Error::Signed`] where the signer does not sign the first,
    /// [`Error::Moved`] where another writer began it meanwhile, and
    /// [`Error::Store`].
    ///
    /// **What a cut left is taken away first**: the partial forms of tiles
    /// full under the head, and those narrower than the head's of the tile
    /// it leaves partial, which a writer cut off between its swap and its
    /// tidy left. They lie where its last append -- at most [`MOST`]
    /// entries -- began, so the opening lists, at each level the head has a
    /// full tile at, the group directory of its last full tile and of the
    /// tile a thousand before, and the partial directory of the tile the
    /// head leaves partial: at most three listings a level, of at most
    /// three thousand names each (a group's thousand tiles, their partial
    /// directories and the groups below it; a tile's 255 widths), and a
    /// removal for each needless partial form found -- whatever the log's
    /// size.
    pub fn open(store: S, signer: G, origin: &str) -> Result<Self, Error> {
        Self::among(store, signer, origin, &[])
    }

    /// The log `origin` in `store`, written by several writers in turn --
    /// `signer` one of them, the keys of the others `others` -- each
    /// appending under its own key: its head read and held to the keys of
    /// them all, or, where the store holds none, begun by `signer`, as
    /// [`Log::open`] begins one. What a log of a person's devices is, each
    /// device appending what it wrote and signing the checkpoint over it
    /// (`atomos-collection`). The writers take the store one at a time, as
    /// [`Log::open`]'s writer holds its directory: an append writes its
    /// tiles before it swaps the head, and the swap alone refuses the
    /// second of two appends at once only after it wrote tiles over the
    /// first's, so a store several writers share holds a lock or a lease of
    /// its own for each append.
    ///
    /// # Errors
    ///
    /// As [`Log::open`]'s, the head held to the keys of every writer.
    pub fn among(
        store: S,
        mut signer: G,
        origin: &str,
        others: &[Verifier],
    ) -> Result<Self, Error> {
        named(origin)?;
        let verifier = Verifier::of(&signer).map_err(Error::Key)?;
        if let Some(bytes) = store.head()? {
            let trusted: Vec<Verifier> = std::iter::once(verifier)
                .chain(others.iter().cloned())
                .collect();
            return Self::kept(store, signer, &trusted, origin, bytes);
        }
        let head = Checkpoint {
            origin: origin.to_owned(),
            size: 0,
            root: hash::EMPTY,
            anchored: None,
            pruned: None,
        };
        let note = head.signed(&mut signer).map_err(Error::Signed)?;
        match store.swap(None, note.as_bytes())? {
            Swapped::Moved => Ok(Self {
                reader: Reader { store, head, note },
                signer,
                untidied: Vec::new(),
            }),
            Swapped::Stale(_) => Err(Error::Moved),
        }
    }

    /// The log `origin` in `store`, signed by `signer`, where it was begun:
    /// its head read and held to the signer's key, as [`Log::open`] reads
    /// it, and never begun -- what a writer opens that knows a log was
    /// begun there, so that one lost is never begun again in its place, in
    /// one reading of the head.
    ///
    /// # Errors
    ///
    /// [`Error::Absent`] of [`HEAD`] where the store holds no head, nothing
    /// written; and as [`Log::open`] where it holds one.
    pub fn reopen(store: S, signer: G, origin: &str) -> Result<Self, Error> {
        named(origin)?;
        let verifier = Verifier::of(&signer).map_err(Error::Key)?;
        let bytes = store.head()?.ok_or_else(|| Error::Absent {
            key: HEAD.to_owned(),
        })?;
        Self::kept(store, signer, &[verifier], origin, bytes)
    }

    /// The log `origin` in `store` whose head is `bytes`, held to
    /// `trusted`, the keys of `signer`, who writes on, and of the writers
    /// beside it: what a cut left taken away first.
    fn kept(
        store: S,
        signer: G,
        trusted: &[Verifier],
        origin: &str,
        bytes: Vec<u8>,
    ) -> Result<Self, Error> {
        let reader = Reader::held(store, origin, trusted, bytes)?;
        let mut log = Self {
            untidied: left(&reader)?,
            reader,
            signer,
        };
        log.tidied()?;
        Ok(log)
    }

    /// The log as its readers meet it: its head, entries and proofs.
    #[must_use]
    pub fn reader(&self) -> &Reader<S> {
        &self.reader
    }

    /// What the anchor's holder does to the counter, `reading` as it read it
    /// -- none where it did not answer -- as [`anchor::asked`] says.
    #[must_use]
    pub fn asked(&self, reading: Option<Reading>) -> Asked {
        anchor::asked(self.reader.head.anchored, reading)
    }

    /// `entries` appended, as one checkpoint over the grown tree, which is
    /// the log's head once it returns; `reading` the anchor's counter as it
    /// was read before this pass, where it anchors one, recorded as
    /// [`anchor::kept`] says. With no entries, a checkpoint of the same
    /// tree, signed anew -- and the count asked for recorded, as a log
    /// anchored once a boot records its boot's.
    ///
    /// Before it writes, the writer holds what it extends to its head: the
    /// head still the store's, the stored tree's root the head's, and the
    /// last, partial bundle's entries their leaves' -- so that a tile
    /// changed under the head is refused, never signed into a fork.
    ///
    /// # Errors
    ///
    /// [`Error::Entry`] where an entry is longer than a bundle holds,
    /// [`Error::Signed`] where the signer does not sign, [`Error::Moved`]
    /// where another writer moved the head -- the log reopened, it goes on
    /// from that head --, [`Error::Mismatch`] where the store does not hold
    /// the tree the head signs, and the errors of reading the tree's tiles:
    /// the head is the one before then; [`Error::Behind`] where `reading`
    /// shows the log behind its counter, which only [`Log::begin_anew`]
    /// anchors over. [`Error::Untidied`] alone comes after the head moved.
    pub fn append(
        &mut self,
        entries: &[&[u8]],
        reading: Option<Reading>,
    ) -> Result<&Checkpoint, Error> {
        self.grown(entries, reading, false)
    }

    /// The log, behind its anchor's counter as `reading` shows it, begun
    /// anew: `entries` appended -- the first the consumer's record of why,
    /// as the velocity brake's epoch is, and what the pass adds after it --
    /// and the count asked for recorded over the log's last anchor, as one
    /// checkpoint.
    ///
    /// # Errors
    ///
    /// As [`Log::append`]'s, but [`Error::Behind`]; [`Error::Cause`] where
    /// `entries` holds none.
    pub fn begin_anew(
        &mut self,
        entries: &[&[u8]],
        reading: Reading,
    ) -> Result<&Checkpoint, Error> {
        if entries.is_empty() {
            return Err(Error::Cause);
        }
        self.grown(entries, Some(reading), true)
    }

    /// `entries` appended, anchored as [`anchor::kept`] says, the log begun
    /// `anew` or not.
    fn grown(
        &mut self,
        entries: &[&[u8]],
        reading: Option<Reading>,
        anew: bool,
    ) -> Result<&Checkpoint, Error> {
        if entries.len() > MOST {
            return Err(Error::Batch {
                entries: entries.len(),
            });
        }
        self.tidied()?;
        let reader = &self.reader;
        if reader.store.head()?.as_deref() != Some(reader.note.as_bytes()) {
            return Err(Error::Moved);
        }
        let anchored = anchor::kept(reader.head.anchored, reading, anew)?;
        let view = reader.view();
        reader.rooted(&view)?;
        let size = reader.head.size;
        if let Some(tile) = Tile::of(Level::Entries, size / WIDTH, size) {
            view.leaves(tile, &read(&reader.store, &EMPTY, tile)?)?;
        }
        let grown = size + entries.len() as u64;
        let mut pending = BTreeMap::new();
        let mut items = Vec::with_capacity(entries.len());
        for entry in entries {
            let mut item = Vec::new();
            bundle::write(&mut item, &[entry]).map_err(Error::Entry)?;
            items.push(item);
        }
        self.extend(&mut pending, Level::Entries, size, grown, &items)?;
        let mut items: Vec<Vec<u8>> = entries
            .iter()
            .map(|entry| hash::leaf(entry).to_vec())
            .collect();
        for level in 0..LEVELS {
            // The tiles this level's items filled hold the next level's.
            items = self
                .extend(&mut pending, Level::Hashes(level), size, grown, &items)?
                .iter()
                .map(|tile| climbed(pending[tile].as_chunks::<SIZE>().0).to_vec())
                .collect();
            if items.is_empty() {
                break;
            }
        }
        let view = View {
            store: &self.reader.store,
            pending: &pending,
            size: grown,
        };
        let head = Checkpoint {
            origin: self.reader.head.origin.clone(),
            size: grown,
            root: proof::range(&view, 0, grown)?,
            anchored,
            pruned: self.reader.head.pruned,
        };
        self.put_all(&pending)?;
        self.moved(head)?;
        self.untidied = pending.keys().copied().collect();
        self.tidied().map_err(Error::Untidied)?;
        Ok(&self.reader.head)
    }

    /// `head` signed and swapped in for the log's head, which it is once
    /// this returns.
    fn moved(&mut self, head: Checkpoint) -> Result<(), Error> {
        let note = head.signed(&mut self.signer).map_err(Error::Signed)?;
        if let Swapped::Stale(_) = self
            .reader
            .store
            .swap(Some(self.reader.note.as_bytes()), note.as_bytes())?
        {
            return Err(Error::Moved);
        }
        self.reader.head = head;
        self.reader.note = note;
        Ok(())
    }

    /// The partial forms the last append made needless taken away: every
    /// one of a tile it filled, and every one narrower than the form it
    /// wrote of a tile it left partial -- needed no more, as the wider form
    /// holds what each held, its prefix.
    fn tidied(&mut self) -> Result<(), io::Error> {
        while let Some(&tile) = self.untidied.last() {
            if tile.full() {
                removed(&self.reader.store, tile, false)?;
            } else {
                narrower(&self.reader.store, tile)?;
            }
            self.untidied.pop();
        }
        Ok(())
    }

    /// The tiles at `level` that the positions from `size`'s count up to
    /// `grown`'s hold `items` at -- each the one before it extended --
    /// added to `pending`; the tiles of them it filled, in order.
    fn extend(
        &self,
        pending: &mut BTreeMap<Tile, Vec<u8>>,
        level: Level,
        size: u64,
        grown: u64,
        items: &[Vec<u8>],
    ) -> Result<Vec<Tile>, Error> {
        let (mut position, to) = (level.positions(size), level.positions(grown));
        let mut taken = 0;
        let mut filled = Vec::new();
        while position < to {
            let index = position / WIDTH;
            let mut bytes = match Tile::of(level, index, size) {
                Some(before) => read(&self.reader.store, pending, before)?,
                None => Vec::new(),
            };
            let end = to.min((index + 1) * WIDTH);
            let count = usize::try_from(end - position).unwrap_or(usize::MAX);
            for item in &items[taken..taken + count] {
                bytes.extend_from_slice(item);
            }
            taken += count;
            position = end;
            let tile = Tile {
                level,
                index,
                width: u16::try_from(end - index * WIDTH).unwrap_or(u16::MAX),
            };
            if tile.full() {
                filled.push(tile);
            }
            pending.insert(tile, bytes);
        }
        Ok(filled)
    }

    /// The tiles `pending` holds written together, as one batch of the
    /// store's ([`Store::create_all`]), each where nothing is or the same
    /// bytes are -- before the head that names them is swapped in, alone and
    /// last, so that no head ever names a tile that is not on the disk; one
    /// that collides, a tile the head does not cover yet that a writer cut
    /// off left, replaced: taken away and written again by itself.
    fn put_all(&self, pending: &BTreeMap<Tile, Vec<u8>>) -> Result<(), Error> {
        let store = &self.reader.store;
        let files: Vec<(String, Vec<u8>)> = pending
            .iter()
            .map(|(tile, bytes)| (tile.path(), bytes.clone()))
            .collect();
        let created = store.create_all(&files)?;
        for ((key, bytes), created) in files.iter().zip(created) {
            if let Created::Collided(_) = created {
                store.remove(key)?;
                match store.create(key, bytes)? {
                    Created::Written | Created::Present => {}
                    Created::Collided(_) => return Err(Error::Moved),
                }
            }
        }
        Ok(())
    }

    /// The entries and leaf tiles of the tiles wholly below `minimum`
    /// taken away, the minimum signed in the head first -- the higher of
    /// it and the one signed before -- so that a power cut in between
    /// leaves them pruned, never lost, and the next prune ends the work;
    /// the tiles above them stay, and with them every root and every proof
    /// at or above `minimum`. The log's head once it returns.
    ///
    /// # Errors
    ///
    /// [`Error::Beyond`] where `minimum` exceeds the log's size,
    /// [`Error::Signed`] and [`Error::Moved`] as [`Log::append`]'s, and
    /// [`Error::Store`].
    pub fn prune(&mut self, minimum: u64) -> Result<&Checkpoint, Error> {
        self.reader.within(minimum)?;
        self.tidied()?;
        let signed = self.reader.head.pruned;
        let minimum = signed.map_or(minimum, |signed| signed.max(minimum));
        if signed != Some(minimum) {
            self.moved(Checkpoint {
                pruned: Some(minimum),
                ..self.reader.head.clone()
            })?;
        }
        // Every time, whether the minimum was signed now or before: a prune
        // cut off ends here.
        for index in 0..minimum / WIDTH {
            for level in [Level::Entries, Level::Hashes(0)] {
                let tile = Tile {
                    level,
                    index,
                    width: 256,
                };
                removed(&self.reader.store, tile, true)?;
            }
        }
        Ok(&self.reader.head)
    }
}

/// `origin` where it can name a log.
fn named(origin: &str) -> Result<(), Error> {
    if note::named(origin) {
        Ok(())
    } else {
        Err(Error::Origin {
            origin: origin.to_owned(),
        })
    }
}

/// Everything of `tile` in `store` taken away: its partial forms and their
/// directory, and -- `whole` -- the tile itself, last, as a reader of an
/// older head reads a partial form from it.
fn removed<S: Store>(store: &S, tile: Tile, whole: bool) -> Result<(), io::Error> {
    let partials = tile.partials();
    for name in store.list(&partials)? {
        store.remove(&format!("{partials}/{name}"))?;
    }
    store.remove(&partials)?;
    if whole {
        store.remove(&tile.path())?;
    }
    Ok(())
}

/// The partial forms of `tile` narrower than it taken away, `tile` and any
/// wider one left.
fn narrower<S: Store>(store: &S, tile: Tile) -> Result<(), io::Error> {
    let partials = tile.partials();
    for name in store.list(&partials)? {
        if width_of(&name).is_some_and(|width| width < tile.width) {
            store.remove(&format!("{partials}/{name}"))?;
        }
    }
    Ok(())
}

/// The width a partial form's name says, in its one way of being written.
fn width_of(name: &str) -> Option<u16> {
    decimal::read(name)
        .and_then(|width| u16::try_from(width).ok())
        .filter(|width| (1..256).contains(width))
}

/// The tiles under `reader`'s head whose needless partial forms may still
/// be in its store, as [`Log::open`] looks for them: the full tiles with
/// partial forms left, and at each level the tile the head leaves partial,
/// whose narrower forms a cut may have left.
fn left<S: Store>(reader: &Reader<S>) -> Result<Vec<Tile>, Error> {
    let size = reader.head.size;
    let mut left = Vec::new();
    for level in [Level::Entries]
        .into_iter()
        .chain((0..LEVELS).map(Level::Hashes))
    {
        if let Some(open) = Tile::of(level, level.positions(size) / WIDTH, size) {
            left.push(open);
        }
        let full = level.positions(size) / WIDTH;
        let groups: BTreeSet<String> = [full.saturating_sub(1001), full.saturating_sub(1)]
            .into_iter()
            .filter(|_| full > 0)
            .map(|index| {
                let path = Tile {
                    level,
                    index,
                    width: 256,
                }
                .path();
                path[..path.rfind('/').unwrap_or(0)].to_owned()
            })
            .collect();
        for group in groups {
            left.extend(
                reader
                    .store
                    .list(&group)?
                    .iter()
                    .filter_map(|name| name.strip_suffix(".p"))
                    .filter_map(|stem| format!("{group}/{stem}").parse::<Tile>().ok())
                    .filter(|tile| tile.index < full),
            );
        }
    }
    Ok(left)
}

/// No tile pending.
static EMPTY: BTreeMap<Tile, Vec<u8>> = BTreeMap::new();

/// The bytes at `tile`: pending, or in the store as [`fetched`] reads it.
fn read<S: Store>(
    store: &S,
    pending: &BTreeMap<Tile, Vec<u8>>,
    tile: Tile,
) -> Result<Vec<u8>, Error> {
    if let Some(bytes) = pending.get(&tile) {
        return Ok(bytes.clone());
    }
    fetched(store, tile)?.ok_or_else(|| Error::Absent { key: tile.path() })
}

/// The indices below `limit` of the entry bundles and leaf tiles `store`
/// holds whole, found by listing its directories, their groups of indices
/// at most as deep as an index of 64 bits is written, and a file named as
/// a group passed over: what a reader reads below a signed minimum,
/// whatever the minimum.
fn kept_below<S: Store>(store: &S, limit: u64) -> Result<BTreeSet<u64>, Error> {
    let mut kept = BTreeSet::new();
    if limit == 0 {
        return Ok(kept);
    }
    for level in [Level::Entries, Level::Hashes(0)] {
        let mut directories = vec![(level.directory(), 0)];
        while let Some((directory, depth)) = directories.pop() {
            // A file named as a group is no group: nothing lies below it.
            let names = match store.list(&directory) {
                Err(error) if error.kind() == io::ErrorKind::NotADirectory => continue,
                listed => listed?,
            };
            for name in names {
                let path = format!("{directory}/{name}");
                // A group is listed as deep as an index's path goes; a
                // deeper one is no group, and its name, starting with `x`,
                // is no tile's last group.
                if name.starts_with('x') && depth < tile::GROUPS {
                    directories.push((path, depth + 1));
                } else if let Ok(tile) = path.parse::<Tile>()
                    && tile.full()
                    && tile.index < limit
                {
                    kept.insert(tile.index);
                }
            }
        }
    }
    Ok(kept)
}

/// The bytes at `tile` in `store`, none where they are not there: a
/// partial tile taken away once a wider form of it was written read as
/// that form's prefix -- the full tile's, as tlog-tiles' clients read it,
/// or a wider partial form's -- its hashes, or its entries behind their
/// lengths.
///
/// A writer beside takes a form away only once a wider one is written: so
/// a form listed and gone when read leaves a wider one or the full tile,
/// and each look asks for a wider form than the last -- at most one a
/// width.
fn fetched<S: Store>(store: &S, tile: Tile) -> Result<Option<Vec<u8>>, Error> {
    if let Some(bytes) = store.read(&tile.path())? {
        return Ok(Some(bytes));
    }
    if tile.full() {
        return Ok(None);
    }
    let full = Tile { width: 256, ..tile };
    let mut least = tile.width;
    loop {
        if let Some(bytes) = store.read(&full.path())? {
            return prefix(tile, full, bytes).map(Some);
        }
        // The narrowest as wide: what an append beyond the head that a cut
        // left is wider than any form a head names.
        let narrowest = store
            .list(&tile.partials())?
            .iter()
            .filter_map(|name| width_of(name))
            .filter(|width| *width >= least)
            .min();
        let Some(width) = narrowest else {
            // None as wide: the tile filled since the full tile was asked
            // for, or the form was never written.
            return store
                .read(&full.path())?
                .map(|bytes| prefix(tile, full, bytes))
                .transpose();
        };
        let wider = Tile { width, ..tile };
        if let Some(bytes) = store.read(&wider.path())? {
            return prefix(tile, wider, bytes).map(Some);
        }
        least = width + 1;
    }
}

/// The first of `bytes` -- the form `wider` of `tile` -- that `tile` holds.
fn prefix(tile: Tile, wider: Tile, mut bytes: Vec<u8>) -> Result<Vec<u8>, Error> {
    let width = usize::from(tile.width);
    let length = match tile.level {
        Level::Hashes(_) => width * SIZE,
        Level::Entries => entries(wider, &bytes)?[..width]
            .iter()
            .map(|entry| 2 + entry.len())
            .sum(),
    };
    bytes.truncate(length);
    Ok(bytes)
}

/// The entries of the bundle `bytes` at `tile`, as many as its width.
fn entries(tile: Tile, bytes: &[u8]) -> Result<Vec<&[u8]>, Error> {
    let key = tile.path();
    let entries = bundle::read(bytes).map_err(|cause| Error::Bundle {
        key: key.clone(),
        cause,
    })?;
    if entries.len() != usize::from(tile.width) {
        return Err(Error::Width {
            key,
            found: entries.len(),
            expected: tile.width,
        });
    }
    Ok(entries)
}

/// The root of the perfect subtree whose leaves are `hashes`, a power of
/// two of them.
fn climbed(hashes: &[Hash]) -> Hash {
    let mut level = hashes.to_vec();
    while level.len() > 1 {
        level = level
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[left, right]| hash::node(left, right))
            .collect();
    }
    level.first().copied().unwrap_or(hash::EMPTY)
}

/// The tree of `size` leaves, as the store and the tiles pending hold it.
struct View<'a, S: Store> {
    store: &'a S,
    pending: &'a BTreeMap<Tile, Vec<u8>>,
    size: u64,
}

impl<S: Store> View<'_, S> {
    /// The hashes of the tile at `level` and `index`, as many as its width.
    fn hashes(&self, level: Level, index: u64) -> Result<Vec<Hash>, Error> {
        let tile = Tile::of(level, index, self.size).ok_or(Error::Beyond {
            asked: index,
            size: self.size,
        })?;
        let key = tile.path();
        let hashes =
            tile::read(&read(self.store, self.pending, tile)?).map_err(|cause| Error::Tile {
                key: key.clone(),
                cause,
            })?;
        if hashes.len() != usize::from(tile.width) {
            return Err(Error::Width {
                key,
                found: hashes.len(),
                expected: tile.width,
            });
        }
        Ok(hashes)
    }

    /// The entries of the bundle `bytes` at `tile` held to their leaves'
    /// hashes in the tile beside it.
    fn leaves(&self, tile: Tile, bytes: &[u8]) -> Result<(), Error> {
        let hashed: Vec<Hash> = entries(tile, bytes)?
            .iter()
            .map(|entry| hash::leaf(entry))
            .collect();
        if hashed != self.hashes(Level::Hashes(0), tile.index)? {
            return Err(Error::Mismatch { key: tile.path() });
        }
        Ok(())
    }
}

impl<S: Store> Subtrees for View<'_, S> {
    type Error = Error;

    fn subtree(&self, level: u32, index: u64) -> Result<Hash, Error> {
        let rise = level % HEIGHT;
        let first = index << rise;
        let tile_level = u8::try_from(level / HEIGHT).unwrap_or(LEVELS);
        let hashes = self.hashes(Level::Hashes(tile_level), first / WIDTH)?;
        let start = usize::try_from(first % WIDTH).unwrap_or(usize::MAX);
        let count = 1 << rise;
        Ok(climbed(&hashes[start..start + count]))
    }
}
