// SPDX-License-Identifier: Apache-2.0

//! A FAT32 volume changed by one transaction: the new tree written beside
//! the old, read back, and switched to by one block -- so that a power cut
//! at any write leaves the old tree or the new, never a state between
//! (REQ-BOOT-195; the owner's D-20261223-0428, decision 0304's item 2,
//! roadmap M7.60).
//!
//! The order, each step's writes settled ([`Medium::settled`]) before the
//! next's:
//!
//! 1. **Read** the volume within its bounds: every copy of the table, and
//!    the tree from the root, each chain bounded and each cluster walked
//!    once. What is **held** is every cluster the tree reaches and every
//!    cluster some copy of the table says is in use.
//! 2. **Allocate** only in **table blocks** -- the stretches of
//!    `max(logical sector, physical block, 4096 bytes)` a device writes
//!    whole -- that hold the entry of no held cluster in any copy, and lie
//!    whole within their copy ([`Transaction::plan`]): a torn write of one
//!    of them reaches no entry the old tree needs.
//! 3. **Write** the new files and a new copy of every directory from the
//!    change up to the **commit directory**, and of every directory whose
//!    parent is copied, `.` and `..` pointing at the copies; then the
//!    tables' entries for them, the last copy first, each settled: the
//!    firmware reads the first (edk2's `FatPkg`). Every other entry, a
//!    foreign one among them, is carried into its directory's copy as it
//!    was; a file whose bytes do not change keeps its clusters.
//! 4. **Verify** ([`Written::verify`]): every block written read back as
//!    written, and the new tree walked as the firmware walks it -- the root
//!    from `BPB_RootClus`, chains from the first copy -- with the commit
//!    laid over the disk: every directory copy as planned, every new file
//!    the bytes handed. Only what verify hands back commits.
//! 5. **Commit** ([`Verified::commit`]): one block of the commit directory
//!    written and settled -- the block holding the changed child's short
//!    entry, whose first-cluster field is the switch. On an ESP atomos owns
//!    the commit directory is the root, cluster 2, and stays there.
//! 6. **Release** ([`Committed::release`]): every cluster in use that the
//!    committed tree does not reach given back -- the last copy first, each
//!    settled -- in table blocks that hold no cluster of that tree; the rest
//!    waits for a transaction that empties its block. Then the file system
//!    information sector, whose loss is harmless.
//!
//! The boot sector and the table block that holds the table's own two
//! entries are never written here: a volume that has neither readable is
//! laid anew by [`fresh`], which zeroes sectors 0 and 6 first and writes
//! them last.
//!
//! Under a directory atomos does not own -- another system's `EFI` on a
//! shared ESP (decision 0061) -- the commit moves down: atomos's own
//! directory ([`Volume::scope`]) is copied and its short entry in the
//! foreign parent is the commit, as no write may copy what is not
//! atomos's. A change whose entries in the commit directory lie in more
//! than one block is refused ([`Error::Spread`]): two transactions do it.
//!
//! `EFI/Linux`, where systemd-boot finds its UKIs, is written with
//! [`SLACK`] clusters of zeroed entries past its last, so that the
//! firmware's rename -- an entry given back and the name appended at the
//! directory's end (edk2's `FatSetInfo`), as systemd-boot counts a try --
//! lands in clusters the directory has and never grows it.
//!
//! [decision 0061]: ../../../docs/decisions/0061-the-system-on-partitions-of-its-own.md

use std::borrow::Cow;
use std::collections::BTreeMap;

use crate::boot::{Directory, FIRST_CLUSTER, Geometry, Kind, Unusable};
use crate::entry;
use crate::medium::{Medium, Memory, Source};
use crate::names::{self, Spelling};
use crate::read::{self, DIRECTORY_LARGEST, Reader};
use crate::write::{self, Format, Layout};

/// FAT32, the one kind a transaction changes: an ESP of the size firmware
/// and atomos make one.
const KIND: Kind = Kind::Fat32;

/// The least a table block is: four kibibytes, the page every disk atomos
/// writes holds whole, whatever its sectors.
const LEAST_BLOCK: u32 = 4_096;

/// The directory a transaction writes with slack: systemd-boot's UKIs'
/// (the Boot Loader Specification's type 2 entries).
pub const SLACKED: &str = "EFI/Linux";

/// The zeroed clusters [`SLACKED`] holds past its last entry: four, 512
/// entries at clusters of four kibibytes.
pub const SLACK: u32 = 4;

/// The most entries a directory has (fatgen103).
const MOST_ENTRIES: usize = 65_536;

/// How many of the largest files a refusal for want of room names.
const NAMED_HOLDERS: usize = 4;

/// Where a volume lies and what its disk writes whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Volume<'s> {
    /// Where it starts on the medium, in bytes.
    pub at: u64,
    /// How many bytes are its own.
    pub bytes: u64,
    /// The disk's physical block, in bytes: what it writes whole or not at
    /// all (`queue/physical_block_size`) -- 512, or 4096 on a 512e or 4Kn
    /// disk.
    pub physical: u32,
    /// The directory below which atomos owns everything, `/`-separated:
    /// empty where it owns the volume, `EFI/atomos` on another system's
    /// ESP. Every change lies below it.
    pub scope: &'s str,
}

atomos_error::error! {
    /// Why a volume could not be changed. Nothing is written where any of
    /// these comes before the commit, and the commit is never written after
    /// one.
    #[derive(Debug)]
    pub enum Error {
        /// A boot sector that describes no volume.
        #[error("the volume's boot sector describes no volume")]
        Unusable(#[source] Unusable),
        /// Not FAT32.
        #[error("the volume is {}, and a transaction changes FAT32 alone", .0.word())]
        NotFat32(Kind),
        /// FAT32's mirroring of its tables turned off, which edk2 refuses to
        /// mount.
        #[error(
            "the volume keeps table {0} alone (`BPB_ExtFlags`), which firmware refuses; nothing is \
             written to it"
        )]
        Unmirrored(u32),
        /// A physical block no disk has.
        #[error("a physical block of {0} bytes, where a disk's is a power of two of 512 or more")]
        Physical(u32),
        /// Tables that do not end within the volume: nothing past it is read.
        #[error("the volume's tables end at byte {0}, past the volume's end")]
        Tables(u64),
        /// A directory the change reaches whose chain or entries do not hold,
        /// or anywhere on the volume a chain that runs into another or into
        /// itself.
        #[error("{path:?} is damaged: {why}; a transaction does not change the volume there")]
        Damaged {
            /// The directory, from the root.
            path: String,
            /// What does not hold.
            why: &'static str,
        },
        /// A name atomos does not write.
        #[error(
            "{0:?} is no name atomos writes: one to 255 of letters, digits, `.`, `_`, `+` and `-`, \
             neither beginning nor ending with a dot"
        )]
        Name(String),
        /// A file where a directory has to be.
        #[error("{0:?} is a file, where a directory has to be")]
        NotADirectory(String),
        /// A directory where a file has to be.
        #[error("{0:?} is a directory, where a file has to be")]
        NotAFile(String),
        /// Nothing where something has to be.
        #[error("there is no {0:?} on the volume")]
        Missing(String),
        /// A change outside what atomos owns.
        #[error("{path:?} lies outside {scope:?}, the one directory atomos writes on this volume")]
        Outside {
            /// The path.
            path: String,
            /// What atomos owns.
            scope: String,
        },
        /// A file FAT cannot hold.
        #[error("{0:?} is four gibibytes or more, which FAT cannot hold")]
        TooLarge(String),
        /// A directory of more entries than FAT has.
        #[error("{0:?} would hold more than the 65,536 entries FAT lets a directory hold")]
        Crowded(String),
        /// Too little room beside what the volume holds.
        #[error(
            "the change needs {wanted} free clusters in table blocks of their own, and the volume \
             has {free}: {holders}"
        )]
        Room {
            /// The clusters the change needs.
            wanted: u32,
            /// The clusters it could have.
            free: u32,
            /// What holds the rest.
            holders: Holders,
        },
        /// The commit directory changed in more than one block, or with no room
        /// in place for a new entry.
        #[error(
            "the change touches the entries of {0:?} in more than one block, or finds no room for a \
             new one in a block of its own; no one write commits it, and two transactions do"
        )]
        Spread(String),
        /// What was read back is not what was written.
        #[error("what was read back at byte {0} of the disk is not what was written; nothing commits")]
        Unequal(u64),
        /// The new tree, read as the firmware reads it, is not as planned.
        #[error("{path:?} does not read back as written: {why}; nothing commits")]
        Unverified {
            /// What does not.
            path: String,
            /// Why.
            why: String,
        },
        /// A fresh volume's layout.
        #[error("the fresh volume could not be laid out")]
        Layout(#[source] write::Error),
        /// The disk could not be read or written.
        #[error("the disk could not be read or written")]
        Io(#[source] std::io::Error),
    }
}

/// What holds the clusters a change could not have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holders {
    /// The clusters the tree reaches.
    pub tree: u32,
    /// The largest files, by path, with the clusters each holds.
    pub largest: Vec<(String, u32)>,
    /// The clusters in use that nothing reaches: lost, or left for a later
    /// transaction to give back.
    pub lost: u32,
    /// The free clusters whose table blocks hold a cluster in use, which a
    /// transaction leaves alone.
    pub beside: u32,
}

impl std::fmt::Display for Holders {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "its tree holds {} clusters", self.tree)?;
        if !self.largest.is_empty() {
            let named: Vec<String> = self
                .largest
                .iter()
                .map(|(path, clusters)| format!("{path} {clusters}"))
                .collect();
            write!(formatter, " (the largest files: {})", named.join(", "))?;
        }
        write!(
            formatter,
            ", {} are in use and reached by nothing, and {} are free beside clusters in use in \
             their table blocks",
            self.lost, self.beside
        )
    }
}

/// What a transaction did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Summary {
    /// The clusters it allocated.
    pub allocated: u32,
    /// The clusters it gave back.
    pub released: u32,
    /// The clusters in use that the committed tree does not reach and that
    /// were left: each in a table block that holds a cluster of the tree,
    /// or all of them on a shared volume.
    pub unreleased: u32,
    /// Whether the volume is another system's ESP atomos shares, on which
    /// nothing is given back until the machine record names the clusters
    /// atomos allocated ([`Committed::release`]).
    pub shared: bool,
}

/// A write a plan makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Write<'a> {
    /// Where, in bytes from the medium's start.
    pub at: u64,
    /// What.
    pub bytes: Cow<'a, [u8]>,
}

/// What a transaction writes before its commit, and the commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan<'a> {
    /// The new clusters' bytes: the new files' and the directory copies'.
    pub data: Vec<Write<'a>>,
    /// The table blocks, by copy, in the order they are written: the last
    /// copy first.
    pub tables: Vec<Vec<Write<'a>>>,
    /// The one write that commits: none for a change of nothing.
    pub commit: Option<Write<'a>>,
    /// The clusters allocated, in order.
    pub allocated: Vec<u32>,
}

/// A bit for each cluster number of a volume.
#[derive(Debug, Clone)]
struct Clusters(Vec<u64>);

impl Clusters {
    /// None of `count` cluster numbers, the table's two among them.
    fn of(count: u32) -> Self {
        Self(vec![0; usize::try_from(count.div_ceil(64)).unwrap_or(0)])
    }

    /// Whether `cluster` is among them.
    fn has(&self, cluster: u32) -> bool {
        self.0
            .get(usize::try_from(cluster / 64).unwrap_or(usize::MAX))
            .is_some_and(|word| word >> (cluster % 64) & 1 == 1)
    }

    /// `cluster` among them: whether it was not before.
    fn put(&mut self, cluster: u32) -> bool {
        let Some(word) = self
            .0
            .get_mut(usize::try_from(cluster / 64).unwrap_or(usize::MAX))
        else {
            return false;
        };
        let bit = 1u64 << (cluster % 64);
        let first = *word & bit == 0;
        *word |= bit;
        first
    }
}

/// A directory of the tree as the transaction read it.
#[derive(Debug, Clone)]
struct Record {
    /// Its path from the root.
    path: String,
    /// Its first cluster.
    first: u32,
    /// Its clusters, in order.
    chain: Vec<u32>,
    /// Every entry its clusters hold.
    entries: Vec<[u8; 32]>,
    /// What does not hold of it, where something does not.
    damage: Option<&'static str>,
}

/// How a chain's walk ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    /// At an entry that names no cluster: the end mark, or what a reader
    /// that only follows a chain takes for one.
    Ended,
    /// At the most it may have, going on.
    Most,
    /// At a cluster walked before.
    Reached,
    /// At a cluster number past the volume.
    Outside,
}

/// What the read of a tree found.
#[derive(Debug, Clone)]
struct Tree {
    /// Its directories, the root first.
    records: Vec<Record>,
    /// Which record each first cluster is.
    by_first: BTreeMap<u32, usize>,
    /// Every cluster it reaches.
    reached: Clusters,
    /// Its largest files, by path, with their clusters, largest first.
    largest: Vec<(String, u32)>,
}

/// A directory of the new tree.
#[derive(Debug, Clone)]
struct Folder<'a> {
    /// Its path from the root.
    path: String,
    /// The folder it is in; none for the commit directory.
    parent: Option<usize>,
    /// What it holds, in order.
    items: Vec<Item<'a>>,
    /// Of the commit directory, the slots of the entries taken away.
    freed: Vec<usize>,
    /// Its first cluster, once allocated.
    first: u32,
    /// Its clusters, once allocated.
    clusters: Vec<u32>,
}

/// An entry of a directory of the new tree, with the pieces of its long
/// name.
#[derive(Debug, Clone)]
struct Item<'a> {
    /// Its eleven characters.
    own: [u8; 11],
    /// Its long name, where it has one.
    long: Option<String>,
    /// The entries that carry it: the pieces of a long name, then its own.
    raw: Vec<[u8; 32]>,
    /// Of the commit directory, where those entries lie: none for one put
    /// there anew.
    slots: Option<Vec<usize>>,
    /// What it is.
    body: Body<'a>,
}

impl Item<'_> {
    /// Whether it is named `name`, as FAT matches a name.
    fn named(&self, name: &str) -> bool {
        !self.label() && names::matches(&self.own, self.long.as_deref(), name)
    }

    /// Its name: the long one, where it has one.
    fn name(&self) -> String {
        self.long
            .clone()
            .unwrap_or_else(|| names::displayed(&self.own))
    }

    /// Its own entry.
    fn short(&self) -> entry::Entry {
        entry::Entry(self.raw.last().copied().unwrap_or([0; 32]))
    }

    /// Whether it is the volume's label.
    fn label(&self) -> bool {
        self.short().label()
    }

    /// Whether it is a directory's.
    fn directory(&self) -> bool {
        self.short().directory()
    }

    /// Its own entry, set to `cluster` and `size`.
    fn pointed(&mut self, cluster: u32, size: u32) {
        let mut short = self.short().0;
        entry::pointed(&mut short, cluster);
        short[28..32].copy_from_slice(&size.to_le_bytes());
        self.owned(short);
    }

    /// Its own entry, the last of its entries, set to `short`: none where
    /// it has no entries.
    fn owned(&mut self, short: [u8; 32]) {
        if let Some(own) = self.raw.last_mut() {
            *own = short;
        }
    }
}

/// What an entry of the new tree is.
#[derive(Debug, Clone)]
enum Body<'a> {
    /// As it was: a file or a directory whose clusters stay, the label.
    Kept,
    /// A file of new bytes.
    Contents(&'a [u8]),
    /// A directory of the new tree, by its place among the folders.
    Folder(usize),
}

/// What wants clusters of a plan.
#[derive(Debug, Clone, Copy)]
enum Wants<'a> {
    /// A folder, by its place.
    Folder(usize),
    /// A file of new bytes: its folder, its place among the folder's
    /// items, and its bytes.
    File(usize, usize, &'a [u8]),
}

/// A FAT32 volume opened for one transaction.
pub struct Transaction<'a> {
    medium: &'a dyn Medium,
    volume: Volume<'a>,
    geometry: Geometry,
    /// The clusters within the volume's bytes.
    within: u32,
    /// The table block, in bytes.
    block: u64,
    /// Each copy's entries, as read and as this transaction sets them.
    tables: Vec<Vec<u32>>,
    /// The root's first cluster, `BPB_RootClus`.
    root: u32,
    tree: Tree,
    held: Clusters,
    /// The commit directory's record.
    commit: usize,
    /// The directories of the new tree, the commit directory first.
    folders: Vec<Folder<'a>>,
    /// The scope's components.
    scope: Vec<String>,
}

impl std::fmt::Debug for Transaction<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Transaction")
            .field("volume", &self.volume)
            .field("within", &self.within)
            .field("block", &self.block)
            .finish_non_exhaustive()
    }
}

impl<'a> Transaction<'a> {
    /// The FAT32 volume `volume` names on `medium`, read for a transaction.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`], [`Error::NotFat32`], [`Error::Unmirrored`],
    /// [`Error::Tables`], and [`Error::Damaged`] for a chain anywhere that
    /// runs into another or into itself, for a volume a transaction does not
    /// change, [`Error::Physical`],
    /// [`Error::Missing`] and [`Error::Damaged`] for a scope whose parent
    /// is not a sound directory, and [`Error::Io`].
    pub fn open(medium: &'a dyn Medium, volume: Volume<'a>) -> Result<Self, Error> {
        if volume.physical < 512 || !volume.physical.is_power_of_two() {
            return Err(Error::Physical(volume.physical));
        }
        let mut boot = [0u8; 512];
        medium.load(&mut boot, volume.at).map_err(Error::Io)?;
        let geometry = Geometry::of(&boot, volume.bytes).map_err(Error::Unusable)?;
        // FAT32's root is a chain, and FAT12's and FAT16's a region alone.
        let Directory::Chain(root) = geometry.root else {
            return Err(Error::NotFat32(geometry.kind));
        };
        if let Some(active) = geometry.active {
            return Err(Error::Unmirrored(active));
        }
        if geometry.data_at > volume.bytes {
            return Err(Error::Tables(geometry.data_at));
        }
        let within = geometry.within;
        let block = u64::from(geometry.sector.max(volume.physical).max(LEAST_BLOCK));
        let tables = (0..geometry.tables)
            .map(|copy| table(medium, volume.at, &geometry, copy))
            .collect::<Result<Vec<_>, _>>()?;
        let tree = Tree::read(medium, (volume.at, &geometry, root), &tables[0], within)?;
        let mut held = tree.reached.clone();
        for copy in &tables {
            for (cluster, value) in (0u32..).zip(copy).skip(2) {
                if value & KIND.mask() != 0 {
                    held.put(cluster);
                }
            }
        }
        let scope: Vec<String> = volume
            .scope
            .split('/')
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect();
        let mut transaction = Self {
            medium,
            volume,
            geometry,
            within,
            block,
            tables,
            root,
            tree,
            held,
            commit: 0,
            folders: Vec::new(),
            scope,
        };
        let parent = transaction.scope.len().saturating_sub(1);
        transaction.commit = transaction.record_at(&transaction.scope[..parent])?;
        if let Some(why) = transaction.tree.records[transaction.commit].damage {
            return Err(Error::Damaged {
                path: transaction.tree.records[transaction.commit].path.clone(),
                why,
            });
        }
        let folder = transaction.folder_of(transaction.commit, None, true);
        transaction.folders.push(folder);
        Ok(transaction)
    }

    /// The file at `path` to hold `contents`: made, with the directories on
    /// its way, or replaced -- kept as it is where its bytes are the same.
    ///
    /// # Errors
    ///
    /// [`Error::Name`], [`Error::Outside`], [`Error::TooLarge`],
    /// [`Error::NotADirectory`] and [`Error::NotAFile`] for a path it
    /// cannot be at, [`Error::Damaged`] for a directory on its way that a
    /// transaction does not copy, and [`Error::Io`]: each refused change
    /// leaves the transaction as it was.
    pub fn put(&mut self, path: &str, contents: &'a [u8]) -> Result<(), Error> {
        self.kept(|transaction| transaction.putting(path, contents))
    }

    /// The file at `path` taken away: whether there was one.
    ///
    /// # Errors
    ///
    /// As [`Self::put`].
    pub fn remove(&mut self, path: &str) -> Result<bool, Error> {
        self.kept(|transaction| transaction.removing(path))
    }

    /// The file at `from` put at `to`, its clusters kept, replacing what is
    /// at `to`.
    ///
    /// # Errors
    ///
    /// [`Error::Missing`] where there is no file at `from`, and as
    /// [`Self::put`].
    pub fn rename(&mut self, from: &str, to: &str) -> Result<(), Error> {
        self.kept(|transaction| transaction.renaming(from, to))
    }

    /// What `change` does to the transaction, kept where it succeeds and
    /// undone where it is refused.
    fn kept<T>(&mut self, change: impl FnOnce(&mut Self) -> Result<T, Error>) -> Result<T, Error> {
        let before = self.folders.clone();
        let done = change(self);
        if done.is_err() {
            self.folders = before;
        }
        done
    }

    /// [`Self::put`], undone by its caller where it is refused.
    fn putting(&mut self, path: &str, contents: &'a [u8]) -> Result<(), Error> {
        let components = self.within_scope(path)?;
        let length = u32::try_from(contents.len()).map_err(|_| Error::TooLarge(path.to_owned()))?;
        if self.unchanged(&components, contents)? {
            return Ok(());
        }
        let (name, directories) = split_last(&components);
        let folder = self.made(directories)?;
        let found = self.folders[folder]
            .items
            .iter()
            .position(|item| item.named(name));
        if let Some(index) = found {
            let item = &mut self.folders[folder].items[index];
            if item.directory() {
                return Err(Error::NotAFile(path.to_owned()));
            }
            item.body = Body::Contents(contents);
            item.pointed(0, length);
        } else {
            let raw = self.spelled(folder, name, entry::made(&[b' '; 11], false, 0, length))?;
            self.folders[folder]
                .items
                .push(item_of(raw, None, Body::Contents(contents)));
        }
        Ok(())
    }

    /// [`Self::remove`], undone by its caller where it is refused.
    fn removing(&mut self, path: &str) -> Result<bool, Error> {
        let components = self.within_scope(path)?;
        let Some((folder, index)) = self.file_found(&components, path)? else {
            return Ok(false);
        };
        let taken = self.folders[folder].items.remove(index);
        if let Some(slots) = taken.slots {
            self.folders[folder].freed.extend(slots);
        }
        Ok(true)
    }

    /// [`Self::rename`], undone by its caller where it is refused.
    fn renaming(&mut self, from: &str, to: &str) -> Result<(), Error> {
        let source = self.within_scope(from)?;
        let target = self.within_scope(to)?;
        let (folder, index) = self
            .file_found(&source, from)?
            .ok_or(Error::Missing(from.to_owned()))?;
        let (to_name, to_directories) = split_last(&target);
        let into = self.made(to_directories)?;
        if let Some(there) = self.folders[into]
            .items
            .iter()
            .find(|item| item.named(to_name))
            && there.directory()
        {
            return Err(Error::NotAFile(to.to_owned()));
        }
        let moved = self.folders[folder].items.remove(index);
        if let Some(slots) = moved.slots.clone() {
            self.folders[folder].freed.extend(slots);
        }
        let there = self.folders[into]
            .items
            .iter()
            .position(|item| item.named(to_name));
        if let Some(there) = there {
            let item = &mut self.folders[into].items[there];
            let mut short = moved.short().0;
            short[..11].copy_from_slice(&item.own);
            item.owned(short);
            item.body = moved.body;
        } else {
            let raw = self.spelled(into, to_name, moved.short().0)?;
            self.folders[into]
                .items
                .push(item_of(raw, None, moved.body));
        }
        Ok(())
    }

    /// What the transaction writes, worked out and nothing written yet.
    ///
    /// # Errors
    ///
    /// [`Error::Room`] where the change does not fit beside what the volume
    /// holds, [`Error::Crowded`], and [`Error::Spread`] where no one block
    /// commits it.
    pub fn plan(mut self) -> Result<Planned<'a>, Error> {
        let plan = self.planned()?;
        Ok(Planned {
            transaction: self,
            plan,
        })
    }

    /// The whole transaction: planned, written, verified, committed and
    /// released.
    ///
    /// # Errors
    ///
    /// As each step.
    pub fn apply(self) -> Result<Summary, Error> {
        self.plan()?.write()?.verify()?.commit()?.release()
    }

    /// The components of `path`, which lies below the scope, each a name
    /// atomos writes.
    fn within_scope(&self, path: &str) -> Result<Vec<String>, Error> {
        let components: Vec<String> = path
            .split('/')
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect();
        if let Some(bad) = components
            .iter()
            .find(|part| names::spelled(part).is_none())
        {
            return Err(Error::Name(bad.clone()));
        }
        let below = components.len() > self.scope.len()
            && components
                .iter()
                .zip(&self.scope)
                .all(|(part, owned)| part.eq_ignore_ascii_case(owned));
        if !below {
            return Err(Error::Outside {
                path: path.to_owned(),
                scope: self.scope.join("/"),
            });
        }
        // From the commit directory on.
        Ok(components[self.scope.len().saturating_sub(1)..].to_vec())
    }

    /// The record of the directory at `components` from the root of the
    /// old tree.
    fn record_at(&self, components: &[String]) -> Result<usize, Error> {
        let mut record = 0;
        for name in components {
            let path = join(&self.tree.records[record].path, name);
            let listed = entry::held(&self.tree.records[record].entries)
                .find(|listed| !listed.entry.label() && listed.named(name))
                .ok_or_else(|| Error::Missing(path.clone()))?;
            // The path as the volume spells it, which its record has.
            let path = join(&self.tree.records[record].path, &listed.name());
            if !listed.entry.directory() {
                return Err(Error::NotADirectory(path));
            }
            record = self.record_of(listed.entry.first(), &path)?;
        }
        Ok(record)
    }

    /// The record of the directory whose first cluster is `first`, at
    /// `path`, which has to be sound.
    fn record_of(&self, first: u32, path: &str) -> Result<usize, Error> {
        let record = *self.tree.by_first.get(&first).ok_or(Error::Damaged {
            path: path.to_owned(),
            why: "its first cluster is none of the volume's directories",
        })?;
        // One entry reaches it: two on one chain refused the volume.
        match self.tree.records[record].damage {
            Some(why) => Err(Error::Damaged {
                path: path.to_owned(),
                why,
            }),
            None => Ok(record),
        }
    }

    /// The folder of the record `record`, in `parent`: the commit
    /// directory's, whose entries keep their slots, or a copy, whose
    /// directories below are copied too.
    fn folder_of(&self, record: usize, parent: Option<usize>, in_place: bool) -> Folder<'a> {
        let mut items = Vec::new();
        let entries = &self.tree.records[record].entries;
        for listed in entry::held(entries) {
            if listed.entry.dot() {
                continue;
            }
            let mut raw: Vec<[u8; 32]> = listed.pieces.iter().map(|at| entries[*at]).collect();
            raw.push(listed.entry.0);
            let slots = in_place.then(|| {
                let mut slots = listed.pieces.clone();
                slots.push(listed.index);
                slots
            });
            items.push(item_of(raw, slots, Body::Kept));
        }
        Folder {
            path: self.tree.records[record].path.clone(),
            parent,
            items,
            freed: Vec::new(),
            first: self.tree.records[record].first,
            clusters: Vec::new(),
        }
    }

    /// A copy of the directory of `record` in the folder `parent`, and of
    /// every directory below it: its place among the folders. Where one
    /// below is damaged, the change is refused, and [`Self::kept`] undoes
    /// the copy.
    fn copied(&mut self, record: usize, parent: usize) -> Result<usize, Error> {
        let top = self.folders.len();
        let folder = self.folder_of(record, Some(parent), false);
        self.folders.push(folder);
        self.copied_below(top)?;
        Ok(top)
    }

    /// Every directory below the copied folder `top` copied too.
    fn copied_below(&mut self, top: usize) -> Result<(), Error> {
        let mut waiting = vec![top];
        while let Some(index) = waiting.pop() {
            for item in 0..self.folders[index].items.len() {
                let it = &self.folders[index].items[item];
                if !it.directory() || it.label() {
                    continue;
                }
                let path = join(&self.folders[index].path, &it.name());
                let record = self.record_of(it.short().first(), &path)?;
                let child = self.folders.len();
                let folder = self.folder_of(record, Some(index), false);
                self.folders.push(folder);
                self.folders[index].items[item].body = Body::Folder(child);
                waiting.push(child);
            }
        }
        Ok(())
    }

    /// The folder at `components`, its last directory's: each directory on
    /// the way copied, and made where it is missing.
    fn made(&mut self, components: &[String]) -> Result<usize, Error> {
        let mut folder = 0;
        for name in components {
            let found = self.folders[folder]
                .items
                .iter()
                .position(|item| item.named(name));
            folder = if let Some(index) = found {
                let item = &self.folders[folder].items[index];
                if !item.directory() {
                    return Err(Error::NotADirectory(join(&self.folders[folder].path, name)));
                }
                if let Body::Folder(below) = item.body {
                    below
                } else {
                    let path = join(&self.folders[folder].path, &item.name());
                    let record = self.record_of(item.short().first(), &path)?;
                    let below = self.copied(record, folder)?;
                    self.folders[folder].items[index].body = Body::Folder(below);
                    below
                }
            } else {
                let raw = self.spelled(folder, name, entry::made(&[b' '; 11], true, 0, 0))?;
                let below = self.folders.len();
                self.folders.push(Folder {
                    path: join(&self.folders[folder].path, name),
                    parent: Some(folder),
                    items: Vec::new(),
                    freed: Vec::new(),
                    first: 0,
                    clusters: Vec::new(),
                });
                self.folders[folder]
                    .items
                    .push(item_of(raw, None, Body::Folder(below)));
                below
            };
        }
        Ok(folder)
    }

    /// The folder of the file at `components`, `path`, and its index there,
    /// the folders on its way copied; none where there is no file -- and then
    /// nothing copied.
    fn file_found(
        &mut self,
        components: &[String],
        path: &str,
    ) -> Result<Option<(usize, usize)>, Error> {
        match self.listed_at(components) {
            None => return Ok(None),
            Some((short, _)) if short.directory() => return Err(Error::NotAFile(path.to_owned())),
            Some(_) => {}
        }
        // Each directory on its way is there: copied, none made.
        let (name, directories) = split_last(components);
        let folder = self.made(directories)?;
        let index = self.folders[folder]
            .items
            .iter()
            .position(|item| item.named(name))
            .ok_or(Error::Missing(path.to_owned()))?;
        Ok(Some((folder, index)))
    }

    /// The entry at `components`, found through the folders this
    /// transaction has copied and below them through the old tree -- nothing
    /// copied to look -- and whether it is as the volume holds it.
    fn listed_at(&self, components: &[String]) -> Option<(entry::Entry, bool)> {
        let (name, directories) = split_last(components);
        let mut folder = Some(0);
        let mut record: Option<usize> = None;
        for directory in directories {
            let short = match folder {
                Some(index) => {
                    let item = self.folders[index]
                        .items
                        .iter()
                        .find(|item| item.named(directory))?;
                    if let Body::Folder(below) = item.body {
                        folder = Some(below);
                        continue;
                    }
                    item.short()
                }
                None => {
                    entry::held(&self.tree.records[record?].entries)
                        .find(|listed| !listed.entry.label() && listed.named(directory))?
                        .entry
                }
            };
            folder = None;
            let below = self.tree.by_first.get(&short.first());
            record = Some(*below.filter(|_| short.directory())?);
        }
        match folder {
            Some(index) => self.folders[index]
                .items
                .iter()
                .find(|item| item.named(name))
                .map(|item| (item.short(), matches!(item.body, Body::Kept))),
            None => entry::held(&self.tree.records[record?].entries)
                .find(|listed| !listed.entry.label() && listed.named(name))
                .map(|listed| (listed.entry, true)),
        }
    }

    /// Whether the file at `components` holds `contents` already, untouched
    /// by this transaction: then it keeps its clusters and nothing is
    /// copied for it.
    fn unchanged(&self, components: &[String], contents: &[u8]) -> Result<bool, Error> {
        let Some((short, _)) = self.listed_at(components).filter(|(short, kept)| {
            *kept && !short.directory() && short.size() as usize == contents.len()
        }) else {
            return Ok(false);
        };
        let cluster = u64::from(self.geometry.cluster);
        let needed = u64::from(short.size()).div_ceil(cluster);
        let mut walked = Clusters::of(self.within + FIRST_CLUSTER);
        let (chain, _) = followed(
            &self.tables[0],
            self.within,
            short.first(),
            needed,
            &mut walked,
        );
        if (chain.len() as u64) < needed {
            return Ok(false);
        }
        let mut held = vec![0u8; contents.len()];
        let each = usize::try_from(cluster).unwrap_or(usize::MAX);
        for (part, number) in held.chunks_mut(each).zip(&chain) {
            self.load(self.geometry.cluster_at(*number), part)?;
        }
        Ok(held == contents)
    }

    /// The entries that carry `name` in `folder`, its own `short` --
    /// whatever its eleven characters -- given the name's: an
    /// eight-and-three name alone, a long one in pieces before an alias no
    /// other entry of the folder has.
    fn spelled(&self, folder: usize, name: &str, short: [u8; 32]) -> Result<Vec<[u8; 32]>, Error> {
        let mut own = short;
        match names::spelled(name).ok_or_else(|| Error::Name(name.to_owned()))? {
            Spelling::Short(eleven) => {
                own[..11].copy_from_slice(&eleven);
                Ok(vec![own])
            }
            Spelling::Long(long) => {
                let taken: Vec<[u8; 11]> = self.folders[folder]
                    .items
                    .iter()
                    .map(|item| {
                        let mut own = item.own;
                        own.make_ascii_uppercase();
                        own
                    })
                    .collect();
                let alias = long
                    .alias(|candidate| taken.contains(candidate))
                    .ok_or(Error::Crowded(self.folders[folder].path.clone()))?;
                own[..11].copy_from_slice(&alias);
                let mut raw = long.pieces(&alias);
                raw.push(own);
                Ok(raw)
            }
        }
    }

    /// The plan: clusters allocated for every folder copied and every new
    /// file, their entries pointed at them, the tables set, and the commit
    /// directory's one block.
    fn planned(&mut self) -> Result<Plan<'a>, Error> {
        let wanted = self.wanted()?;
        let total: u32 = wanted.iter().map(|(_, count)| *count).sum();
        let allocated = self.allocated(total)?;
        let cluster = self.geometry.cluster as usize;
        let mut data = Vec::new();
        let mut given = allocated.iter().copied();
        for (wants, count) in wanted {
            let clusters: Vec<u32> = given.by_ref().take(count as usize).collect();
            self.chained(&clusters);
            let first = clusters.first().copied().unwrap_or(0);
            match wants {
                Wants::Folder(folder) => {
                    self.folders[folder].first = first;
                    self.folders[folder].clusters = clusters;
                }
                Wants::File(folder, at, contents) => {
                    let length = u32::try_from(contents.len()).unwrap_or(u32::MAX);
                    self.folders[folder].items[at].pointed(first, length);
                    for (start, run) in runs(&clusters) {
                        let from = start * cluster;
                        let to = (from + run * cluster).min(contents.len());
                        data.push(Write {
                            at: self.volume.at + self.geometry.cluster_at(clusters[start]),
                            bytes: Cow::Borrowed(&contents[from..to]),
                        });
                    }
                }
            }
        }
        // Every copy's entry in its parent pointed at it.
        for index in 1..self.folders.len() {
            let first = self.folders[index].first;
            let parent = self.folders[index].parent.unwrap_or(0);
            for item in self.folders[parent]
                .items
                .iter_mut()
                .filter(|item| matches!(item.body, Body::Folder(below) if below == index))
            {
                item.pointed(first, 0);
            }
        }
        for index in 1..self.folders.len() {
            let bytes = self.laid_out(index);
            let clusters = &self.folders[index].clusters;
            for (start, run) in runs(clusters) {
                let from = start * cluster;
                data.push(Write {
                    at: self.volume.at + self.geometry.cluster_at(clusters[start]),
                    bytes: Cow::Owned(bytes[from..from + run * cluster].to_vec()),
                });
            }
        }
        let tables = self.table_writes(&allocated);
        let commit = self.commit_write()?;
        Ok(Plan {
            data,
            tables,
            commit,
            allocated,
        })
    }

    /// What wants clusters, and how many: each folder copied or made --
    /// [`SLACKED`] with its slack -- and each file of new bytes.
    fn wanted(&self) -> Result<Vec<(Wants<'a>, u32)>, Error> {
        let cluster = self.geometry.cluster;
        let mut wanted = Vec::new();
        for (index, folder) in self.folders.iter().enumerate().skip(1) {
            let entries = 2 + folder
                .items
                .iter()
                .map(|item| item.raw.len())
                .sum::<usize>();
            if entries > MOST_ENTRIES {
                return Err(Error::Crowded(folder.path.clone()));
            }
            let own = u32::try_from(entries * 32)
                .unwrap_or(u32::MAX)
                .div_ceil(cluster);
            let slack = if folder.path.eq_ignore_ascii_case(SLACKED) {
                SLACK
            } else {
                0
            };
            wanted.push((Wants::Folder(index), own + slack));
        }
        for (index, folder) in self.folders.iter().enumerate() {
            for (at, item) in folder.items.iter().enumerate() {
                if let Body::Contents(contents) = item.body {
                    let length = u32::try_from(contents.len()).unwrap_or(u32::MAX);
                    wanted.push((Wants::File(index, at, contents), length.div_ceil(cluster)));
                }
            }
        }
        Ok(wanted)
    }

    /// `count` clusters in table blocks that hold no held cluster, in
    /// order.
    fn allocated(&self, count: u32) -> Result<Vec<u32>, Error> {
        let free = self.allocatable();
        let given: Vec<u32> = (FIRST_CLUSTER..self.within + FIRST_CLUSTER)
            .filter(|cluster| free.has(*cluster))
            .take(count as usize)
            .collect();
        if given.len() < count as usize {
            let total = (FIRST_CLUSTER..self.within + FIRST_CLUSTER)
                .filter(|cluster| free.has(*cluster))
                .count();
            return Err(Error::Room {
                wanted: count,
                free: u32::try_from(total).unwrap_or(u32::MAX),
                holders: self.holders(&free),
            });
        }
        Ok(given)
    }

    /// The clusters a transaction may allocate: each whose entry, in every
    /// copy, lies in a table block wholly within its copy that holds no
    /// held cluster's entry and no entry but a cluster's of the volume.
    fn allocatable(&self) -> Clusters {
        let blocked = self.blocks_holding(|cluster| self.held.has(cluster));
        let mut free = Clusters::of(self.within + FIRST_CLUSTER);
        for cluster in FIRST_CLUSTER..self.within + FIRST_CLUSTER {
            let clear = (0..self.geometry.tables).all(|copy| {
                let (block, whole) = self.table_block(copy, cluster);
                whole && !blocked.contains(&(copy, block))
            });
            if clear {
                free.put(cluster);
            }
        }
        free
    }

    /// The table blocks, by copy, that hold the entry of a cluster
    /// `holding` says, or of the table's own two.
    fn blocks_holding(
        &self,
        holding: impl Fn(u32) -> bool,
    ) -> std::collections::BTreeSet<(u32, u64)> {
        let mut blocked = std::collections::BTreeSet::new();
        for copy in 0..self.geometry.tables {
            for cluster in [0, 1] {
                blocked.insert((copy, self.table_block(copy, cluster).0));
            }
            for cluster in FIRST_CLUSTER..self.within + FIRST_CLUSTER {
                if holding(cluster) {
                    blocked.insert((copy, self.table_block(copy, cluster).0));
                }
            }
        }
        blocked
    }

    /// Where the entry of `cluster` in table `copy` is, in bytes from the
    /// medium's start.
    fn entry_at(&self, copy: u32, cluster: u32) -> u64 {
        self.volume.at
            + self.geometry.table_at
            + u64::from(copy) * self.geometry.table_bytes()
            + u64::from(cluster) * 4
    }

    /// The table block the entry of `cluster` in `copy` lies in, and
    /// whether that block lies wholly within the copy.
    fn table_block(&self, copy: u32, cluster: u32) -> (u64, bool) {
        let block = self.entry_at(copy, cluster) / self.block;
        let start = self.entry_at(copy, 0);
        let end = start + self.geometry.table_bytes();
        let whole = block * self.block >= start && (block + 1) * self.block <= end;
        (block, whole)
    }

    /// What holds the volume's clusters, for a refusal for want of room.
    fn holders(&self, free: &Clusters) -> Holders {
        let range = FIRST_CLUSTER..self.within + FIRST_CLUSTER;
        let tree = range
            .clone()
            .filter(|cluster| self.tree.reached.has(*cluster))
            .count();
        let lost = range
            .clone()
            .filter(|cluster| self.held.has(*cluster) && !self.tree.reached.has(*cluster))
            .count();
        let beside = range
            .filter(|cluster| !self.held.has(*cluster) && !free.has(*cluster))
            .count();
        Holders {
            tree: u32::try_from(tree).unwrap_or(u32::MAX),
            largest: self.tree.largest.clone(),
            lost: u32::try_from(lost).unwrap_or(u32::MAX),
            beside: u32::try_from(beside).unwrap_or(u32::MAX),
        }
    }

    /// `clusters` chained in every copy of the table, in order, the last
    /// ended.
    fn chained(&mut self, clusters: &[u32]) {
        for (index, cluster) in clusters.iter().enumerate() {
            let next = clusters
                .get(index + 1)
                .copied()
                .unwrap_or_else(|| KIND.end());
            for copy in &mut self.tables {
                let entry = &mut copy[*cluster as usize];
                *entry = (*entry & !KIND.mask()) | next;
            }
        }
    }

    /// The table blocks of `clusters`' entries, by copy, the last copy
    /// first: each block whole, as the table now holds it.
    fn table_writes(&self, clusters: &[u32]) -> Vec<Vec<Write<'a>>> {
        let mut out = Vec::new();
        for copy in (0..self.geometry.tables).rev() {
            let mut blocks: Vec<u64> = clusters
                .iter()
                .map(|cluster| self.table_block(copy, *cluster).0)
                .collect();
            blocks.dedup();
            out.push(
                blocks
                    .into_iter()
                    .map(|block| self.table_block_bytes(copy, block))
                    .collect(),
            );
        }
        out
    }

    /// Table block `block` of `copy`, whole, as the table now holds it.
    fn table_block_bytes(&self, copy: u32, block: u64) -> Write<'a> {
        let at = block * self.block;
        let first = (at - self.entry_at(copy, 0)) / 4;
        let count = self.block / 4;
        let bytes: Vec<u8> = (first..first + count)
            .flat_map(|cluster| {
                self.tables[copy as usize]
                    .get(usize::try_from(cluster).unwrap_or(usize::MAX))
                    .copied()
                    .unwrap_or(0)
                    .to_le_bytes()
            })
            .collect();
        Write {
            at,
            bytes: Cow::Owned(bytes),
        }
    }

    /// The entries of the copied folder `index`, laid out: `.`, `..`, every
    /// item's, and noughts to its clusters' end.
    fn laid_out(&self, index: usize) -> Vec<u8> {
        let folder = &self.folders[index];
        let parent = folder.parent.unwrap_or(0);
        // `..` of a directory in the root is nought, whatever cluster the
        // root is.
        let up = if parent == 0 && self.scope.len() <= 1 {
            0
        } else {
            self.folders[parent].first
        };
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&entry::made(b".          ", true, folder.first, 0));
        bytes.extend_from_slice(&entry::made(b"..         ", true, up, 0));
        for item in &folder.items {
            bytes.extend(item.raw.iter().flatten());
        }
        bytes.resize(folder.clusters.len() * self.geometry.cluster as usize, 0);
        bytes
    }

    /// The commit directory's new entries, and the one write that puts
    /// them: none where nothing in it changes.
    fn commit_write(&mut self) -> Result<Option<Write<'a>>, Error> {
        let old = self.tree.records[self.commit].entries.clone();
        let mut raw = old.clone();
        for slot in &self.folders[0].freed {
            raw[*slot][0] = entry::GIVEN_BACK;
        }
        for item in &self.folders[0].items {
            for (slot, one) in item.slots.iter().flatten().zip(&item.raw) {
                raw[*slot] = *one;
            }
        }
        for index in 0..self.folders[0].items.len() {
            if self.folders[0].items[index].slots.is_some() {
                continue;
            }
            let run = self.folders[0].items[index].raw.clone();
            let start = self
                .placement(&old, &raw, run.len())
                .ok_or_else(|| Error::Spread(self.folders[0].path.clone()))?;
            let end = ended(&raw);
            for (offset, one) in run.iter().enumerate() {
                raw[start + offset] = *one;
            }
            // Past the old end every entry is free, whatever it holds: the
            // one after the run ends the directory now.
            let after = start + run.len();
            if after > end && after < raw.len() {
                raw[after][0] = entry::END;
            }
            self.folders[0].items[index].slots = Some((start..after).collect());
        }
        let changed: Vec<usize> = (0..raw.len())
            .filter(|slot| raw[*slot] != old[*slot])
            .collect();
        let (Some(&low), Some(&high)) = (changed.first(), changed.last()) else {
            return Ok(None);
        };
        let per_cluster = self.geometry.cluster as usize / 32;
        let physical = u64::from(self.volume.physical);
        if low / per_cluster != high / per_cluster
            || self.slot_at(low) / physical != (self.slot_at(high) + 31) / physical
        {
            return Err(Error::Spread(self.folders[0].path.clone()));
        }
        // Whole sectors, counted from the volume's start, within the one
        // cluster -- a cluster is whole sectors -- or, where a sector is
        // larger than a physical block, the one block: what else the
        // sector holds is not written, so no tear can reach it.
        let unit = u64::from(self.geometry.sector).min(physical);
        let at = self.volume.at;
        let from = at + (self.slot_at(low) - at) / unit * unit;
        let to = at + (self.slot_at(high) + 32 - at).next_multiple_of(unit);
        let first = low - low % per_cluster
            + usize::try_from((from - self.slot_at(low - low % per_cluster)) / 32).unwrap_or(0);
        let count = usize::try_from((to - from) / 32).unwrap_or(0);
        let bytes: Vec<u8> = raw[first..first + count]
            .iter()
            .flatten()
            .copied()
            .collect();
        Ok(Some(Write {
            at: from,
            bytes: Cow::Owned(bytes),
        }))
    }

    /// Where a run of `length` free entries of the commit directory starts
    /// in one block, among `raw` -- as `old` held them, the transaction's
    /// changes on them: in the block the directory changes in already,
    /// where it changes; at the directory's end at the latest, as an entry
    /// past the end is never read; and with the entry after it, where that
    /// one has to end the directory anew, in the same block.
    fn placement(&self, old: &[[u8; 32]], raw: &[[u8; 32]], length: usize) -> Option<usize> {
        let physical = u64::from(self.volume.physical);
        let end = ended(raw);
        let block = |slot: usize| self.slot_at(slot) / physical;
        let changed = (0..raw.len())
            .find(|slot| raw[*slot] != old[*slot])
            .map(block);
        let fits = |start: usize| {
            let after = start + length;
            after <= raw.len()
                && (start..after.min(end)).all(|slot| raw[slot][0] == entry::GIVEN_BACK)
                && block(start) == block(after - 1)
                && (after <= end
                    || after == raw.len()
                    || raw[after][0] == entry::END
                    || block(after) == block(start))
                && changed.is_none_or(|changed| block(start) == changed)
        };
        (0..=end).find(|start| fits(*start))
    }

    /// Where entry `slot` of the commit directory lies, in bytes from the
    /// medium's start.
    fn slot_at(&self, slot: usize) -> u64 {
        let per_cluster = self.geometry.cluster as usize / 32;
        let chain = &self.tree.records[self.commit].chain;
        self.volume.at
            + self.geometry.cluster_at(chain[slot / per_cluster])
            + (slot % per_cluster) as u64 * 32
    }

    /// `bytes` filled from the volume at `from`, in bytes from its start.
    fn load(&self, from: u64, bytes: &mut [u8]) -> Result<(), Error> {
        self.medium
            .load(bytes, self.volume.at + from)
            .map_err(Error::Io)
    }
}

/// A transaction planned, nothing written yet.
#[derive(Debug)]
pub struct Planned<'a> {
    transaction: Transaction<'a>,
    plan: Plan<'a>,
}

impl<'a> Planned<'a> {
    /// What it writes.
    #[must_use]
    pub fn plan(&self) -> &Plan<'a> {
        &self.plan
    }

    /// The bytes before the commit where the transaction may write them:
    /// each allocated cluster's, and each table block, by copy, that holds
    /// the entry of no cluster the volume held -- the allocation set, by
    /// where each stretch starts and how long it is, stretches that meet
    /// joined.
    #[must_use]
    pub fn allocation(&self) -> Vec<(u64, u64)> {
        let transaction = &self.transaction;
        let cluster = u64::from(transaction.geometry.cluster);
        let mut stretches: Vec<(u64, u64)> = self
            .plan
            .allocated
            .iter()
            .map(|number| {
                (
                    transaction.volume.at + transaction.geometry.cluster_at(*number),
                    cluster,
                )
            })
            .collect();
        let free = transaction.allocatable();
        for copy in 0..transaction.geometry.tables {
            let mut blocks: Vec<u64> = (FIRST_CLUSTER..transaction.within + FIRST_CLUSTER)
                .filter(|number| free.has(*number))
                .map(|number| transaction.table_block(copy, number).0)
                .collect();
            blocks.dedup();
            stretches.extend(
                blocks
                    .into_iter()
                    .map(|block| (block * transaction.block, transaction.block)),
            );
        }
        stretches.sort_unstable();
        // Stretches that meet are one: a file's run is one write.
        let mut joined: Vec<(u64, u64)> = Vec::with_capacity(stretches.len());
        for (at, length) in stretches {
            match joined.last_mut() {
                Some((start, run)) if *start + *run == at => *run += length,
                _ => joined.push((at, length)),
            }
        }
        joined
    }

    /// Everything before the commit written: the new clusters, then each
    /// copy of the table, the last first, each settled.
    ///
    /// # Errors
    ///
    /// [`Error::Io`].
    pub fn write(self) -> Result<Written<'a>, Error> {
        let medium = self.transaction.medium;
        for write in &self.plan.data {
            medium.store(&write.bytes, write.at).map_err(Error::Io)?;
        }
        for copy in &self.plan.tables {
            for write in copy {
                medium.store(&write.bytes, write.at).map_err(Error::Io)?;
            }
            medium.settled().map_err(Error::Io)?;
        }
        Ok(Written(self))
    }
}

/// A transaction written up to its commit.
#[derive(Debug)]
pub struct Written<'a>(Planned<'a>);

impl<'a> Written<'a> {
    /// Every block written read back, and the new tree read as the
    /// firmware reads it with the commit laid over the disk: every
    /// directory copy and the commit directory as planned, every new file
    /// the bytes it was handed.
    ///
    /// # Errors
    ///
    /// [`Error::Unequal`] and [`Error::Unverified`] where something does not
    /// read back as written, and [`Error::Io`].
    pub fn verify(self) -> Result<Verified<'a>, Error> {
        let Planned { transaction, plan } = &self.0;
        let medium = transaction.medium;
        for write in plan.data.iter().chain(plan.tables.iter().flatten()) {
            let mut read = vec![0u8; write.bytes.len()];
            medium.load(&mut read, write.at).map_err(Error::Io)?;
            if read != *write.bytes {
                let differs = read
                    .iter()
                    .zip(write.bytes.iter())
                    .position(|(a, b)| a != b);
                return Err(Error::Unequal(write.at + differs.unwrap_or(0) as u64));
            }
        }
        let mut path = String::new();
        match read_back(transaction, plan, &mut path) {
            Ok(None) => {}
            Ok(Some(why)) => {
                return Err(Error::Unverified {
                    path,
                    why: why.to_owned(),
                });
            }
            Err(error) => {
                return Err(Error::Unverified {
                    path,
                    why: error.to_string(),
                });
            }
        }
        Ok(Verified(self))
    }
}

/// The new tree of `transaction`, read as the firmware reads it with
/// `plan`'s commit laid over the disk: what of it is not as planned, and
/// `path` the directory or file being read when the answer came -- every
/// directory copy's entries as laid out, every new file's bytes as handed.
fn read_back(
    transaction: &Transaction<'_>,
    plan: &Plan<'_>,
    path: &mut String,
) -> Result<Option<&'static str>, read::Error> {
    let over = Over {
        medium: transaction.medium,
        commit: plan.commit.as_ref(),
    };
    let reader = Reader::open(&over, transaction.volume.at, transaction.volume.bytes)?;
    for (index, folder) in transaction.folders.iter().enumerate().skip(1) {
        path.clone_from(&folder.path);
        let read = match reader.directory(path)? {
            Some(directory) if directory == Directory::Chain(folder.first) => {
                reader.entries(directory)?
            }
            _ => Vec::new(),
        };
        if read.as_flattened() != transaction.laid_out(index).as_slice() {
            return Ok(Some("its entries are not those written"));
        }
    }
    for folder in &transaction.folders {
        for item in &folder.items {
            let Body::Contents(contents) = item.body else {
                continue;
            };
            *path = join(&folder.path, &item.name());
            if reader.file(path, u32::MAX)?.as_deref() != Some(contents) {
                return Ok(Some("its bytes are not those handed"));
            }
        }
    }
    Ok(None)
}

/// A transaction written and read back as planned: the one value its
/// commit takes.
#[derive(Debug)]
pub struct Verified<'a>(Written<'a>);

impl<'a> Verified<'a> {
    /// The commit: its one block written and settled.
    ///
    /// # Errors
    ///
    /// [`Error::Io`]: then the disk holds the old tree, or the new.
    pub fn commit(self) -> Result<Committed<'a>, Error> {
        let Planned { transaction, plan } = (self.0).0;
        if let Some(commit) = &plan.commit {
            transaction
                .medium
                .store(&commit.bytes, commit.at)
                .map_err(Error::Io)?;
            transaction.medium.settled().map_err(Error::Io)?;
        }
        let allocated = u32::try_from(plan.allocated.len()).unwrap_or(u32::MAX);
        Ok(Committed(transaction, allocated))
    }
}

/// A transaction committed: the disk holds the new tree.
#[derive(Debug)]
pub struct Committed<'a>(Transaction<'a>, u32);

impl Committed<'_> {
    /// The clusters the committed tree does not reach given back, the last
    /// copy of the table first, each settled, in table blocks that hold no
    /// cluster of that tree; then the file system information sector's
    /// count of free clusters and its hint of the next, settled.
    ///
    /// On a volume atomos owns whole (scope `""`) every such cluster is
    /// given back, whoever left it: the boot side heals itself
    /// (D-20261223-0428). On another system's ESP atomos shares none is: it
    /// may give back only what it allocated itself, which nothing records
    /// until the machine record does (roadmap M7.61),
    /// and it repairs no other system's volume (D-20261223-0423-2) --
    /// [`Summary::shared`] says so.
    ///
    /// # Errors
    ///
    /// [`Error::Io`]: then clusters stay in use that nothing reaches, which
    /// a later transaction gives back.
    pub fn release(self) -> Result<Summary, Error> {
        let Committed(mut transaction, allocated) = self;
        let tree = Tree::read(
            transaction.medium,
            (
                transaction.volume.at,
                &transaction.geometry,
                transaction.root,
            ),
            &transaction.tables[0],
            transaction.within,
        )?;
        let live = tree.reached;
        let shared = !transaction.scope.is_empty();
        let blocked = transaction.blocks_holding(|cluster| live.has(cluster));
        let bad = KIND.bad();
        let mut released = Vec::new();
        let mut unreleased = 0u32;
        for cluster in FIRST_CLUSTER..transaction.within + FIRST_CLUSTER {
            let index = cluster as usize;
            let used = transaction
                .tables
                .iter()
                .any(|copy| copy[index] & KIND.mask() != 0);
            let marked_bad = transaction
                .tables
                .iter()
                .any(|copy| copy[index] & KIND.mask() == bad);
            if !used || live.has(cluster) || marked_bad {
                continue;
            }
            let clear = !shared
                && (0..transaction.geometry.tables).all(|copy| {
                    let (block, whole) = transaction.table_block(copy, cluster);
                    whole && !blocked.contains(&(copy, block))
                });
            if clear {
                released.push(cluster);
            } else {
                unreleased += 1;
            }
        }
        for copy in &mut transaction.tables {
            for cluster in &released {
                let entry = &mut copy[*cluster as usize];
                *entry &= !KIND.mask();
            }
        }
        for copy in transaction.table_writes(&released) {
            for write in &copy {
                transaction
                    .medium
                    .store(&write.bytes, write.at)
                    .map_err(Error::Io)?;
            }
            transaction.medium.settled().map_err(Error::Io)?;
        }
        transaction.informed()?;
        Ok(Summary {
            allocated,
            released: u32::try_from(released.len()).unwrap_or(u32::MAX),
            unreleased,
            shared,
        })
    }
}

impl Transaction<'_> {
    /// The file system information sector's free count and next free
    /// cluster set as the first copy of the table says, where the sector is
    /// there and signed and lies in a physical block of its own, and
    /// settled.
    fn informed(&self) -> Result<(), Error> {
        let Some(information) = self.geometry.information else {
            return Ok(());
        };
        // A sector of 512 bytes on a disk of 4096-byte blocks shares its
        // block with the boot sector, and a torn write of it takes the boot
        // sector with it: there it is left as it was, its hints stale,
        // which every reader checks before it trusts them.
        let physical = u64::from(self.volume.physical);
        let block = |at: u64| (self.volume.at + at) / physical;
        let boots = [Some(0), self.geometry.backup];
        if boots
            .into_iter()
            .flatten()
            .any(|boot| block(boot) == block(information))
        {
            return Ok(());
        }
        self.inform(information)
    }

    /// The information sector at `information` set as the first copy of the
    /// table says, where it is signed, and settled: what [`Self::informed`]
    /// does once the sector's block is its own, and what [`fresh`] does in
    /// memory, where nothing tears.
    fn inform(&self, information: u64) -> Result<(), Error> {
        let mut sector = [0u8; 512];
        self.load(information, &mut sector)?;
        if sector[..4] != *b"RRaA" || sector[484..488] != *b"rrAa" {
            return Ok(());
        }
        let mut free = (FIRST_CLUSTER..self.within + FIRST_CLUSTER)
            .filter(|cluster| self.tables[0][*cluster as usize] & KIND.mask() == 0);
        let next = free.next();
        let count = u32::from(next.is_some()) + u32::try_from(free.count()).unwrap_or(0);
        let mut said = [0u8; 8];
        said[..4].copy_from_slice(&count.to_le_bytes());
        said[4..].copy_from_slice(&next.unwrap_or(u32::MAX).to_le_bytes());
        self.medium
            .store(&said, self.volume.at + information + 488)
            .map_err(Error::Io)?;
        self.medium.settled().map_err(Error::Io)
    }
}

/// The medium with a planned commit laid over it: the new tree as it will
/// read once the commit is written.
struct Over<'m> {
    medium: &'m dyn Medium,
    commit: Option<&'m Write<'m>>,
}

impl Source for Over<'_> {
    fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error> {
        self.medium.load(bytes, at)?;
        if let Some(commit) = self.commit {
            let end = at + bytes.len() as u64;
            let stop = commit.at + commit.bytes.len() as u64;
            let (from, to) = (at.max(commit.at), end.min(stop));
            if from < to {
                let into = usize::try_from(from - at).unwrap_or(usize::MAX);
                let taken = usize::try_from(from - commit.at).unwrap_or(usize::MAX);
                let count = usize::try_from(to - from).unwrap_or(0);
                bytes[into..into + count].copy_from_slice(&commit.bytes[taken..taken + count]);
            }
        }
        Ok(())
    }
}

/// A volume laid anew on `medium` at `at`, holding `files`: what a disk with
/// no readable volume -- a replaced disk's ESP, a spare's -- is given.
///
/// The volume is laid out by the one geometry the build's writer lays
/// ([`write::write`]), empty, and `files` are put on it by a transaction in
/// memory ([`Memory`]), so that it holds what a transaction leaves --
/// `EFI/Linux`'s slack among it. Then the disk: its sectors 0 and 6, the
/// boot sector and its copy, zeroed first and settled, as edk2 refuses a
/// volume whose boot sector says no reserved sector; every other block
/// written, settled and read back; then sector 6, settled, and sector 0,
/// settled. A cut before the last leaves no volume that reads, and the
/// next start writes it again.
///
/// # Errors
///
/// [`Error::Layout`] where the layout is no volume, [`Error::Room`] where
/// it does not hold `files`, [`Error::Unequal`] where the disk does not
/// read back what was written, and [`Error::Io`].
pub fn fresh(
    medium: &dyn Medium,
    at: u64,
    layout: Layout,
    format: &Format,
    physical: u32,
    files: &[write::File<'_>],
) -> Result<Summary, Error> {
    let empty = write::write(&[], layout, format).map_err(Error::Layout)?;
    let memory = Memory::new(empty.bytes);
    for piece in &empty.pieces {
        memory.store(&piece.bytes, piece.at).map_err(Error::Io)?;
    }
    // In memory nothing tears: a block of the least size the allocator
    // keeps apart, so that the root's entries are not held to the disk's
    // block, and the information sector set after.
    let volume = Volume {
        at: 0,
        bytes: empty.bytes,
        physical: physical.max(LEAST_BLOCK),
        scope: "",
    };
    let mut transaction = Transaction::open(&memory, volume)?;
    // The root's cluster whole: the empty volume's root has no entry, and
    // what a disk held there before would read as entries.
    let (sector, cluster) = (transaction.geometry.sector, transaction.geometry.cluster);
    let root = transaction.geometry.cluster_at(transaction.root);
    memory
        .store(&vec![0u8; cluster as usize], root)
        .map_err(Error::Io)?;
    for file in files {
        transaction.put(file.path, file.contents)?;
    }
    let summary = transaction.apply()?;
    let laid = Transaction::open(&memory, volume)?;
    let information = laid.geometry.information;
    information.map(|at| laid.inform(at)).transpose()?;
    laid_on(medium, at, &memory, u64::from(sector))?;
    Ok(summary)
}

/// What `memory` holds laid on `medium` at `at`, in sectors of `sector`
/// bytes: sectors 0 and 6 zeroed and settled; every other block written,
/// settled and read back; then sector 6, settled, and sector 0, settled.
fn laid_on(medium: &dyn Medium, at: u64, memory: &Memory, sector: u64) -> Result<(), Error> {
    let boots = [0, 6 * sector];
    let whole = usize::try_from(sector).unwrap_or(usize::MAX);
    for boot in boots {
        medium
            .store(&vec![0u8; whole], at + boot)
            .map_err(Error::Io)?;
    }
    medium.settled().map_err(Error::Io)?;
    let mut rest: Vec<(u64, Vec<u8>)> = Vec::new();
    for (start, block) in memory.blocks() {
        let end = start + block.len() as u64;
        let mut from = start;
        for boot in boots.into_iter().filter(|boot| (start..end).contains(boot)) {
            rest.push((
                from,
                block[offset(from - start)..offset(boot - start)].to_vec(),
            ));
            from = boot + sector;
        }
        rest.push((
            from,
            block[offset(from - start).min(block.len())..].to_vec(),
        ));
    }
    rest.retain(|(_, bytes)| !bytes.is_empty());
    for (start, bytes) in &rest {
        medium.store(bytes, at + start).map_err(Error::Io)?;
    }
    medium.settled().map_err(Error::Io)?;
    for (start, bytes) in &rest {
        let mut read = vec![0u8; bytes.len()];
        medium.load(&mut read, at + start).map_err(Error::Io)?;
        if read != *bytes {
            return Err(Error::Unequal(at + start));
        }
    }
    for boot in [6 * sector, 0] {
        let mut bytes = vec![0u8; whole];
        memory.load(&mut bytes, boot).map_err(Error::Io)?;
        medium.store(&bytes, at + boot).map_err(Error::Io)?;
        medium.settled().map_err(Error::Io)?;
    }
    Ok(())
}

/// `bytes`, a count within a block, as an index.
fn offset(bytes: u64) -> usize {
    usize::try_from(bytes).unwrap_or(usize::MAX)
}

impl Tree {
    /// The tree of the volume `geometry` describes, at `at` on `medium`,
    /// its chains as `table` links them, within its `within` clusters:
    /// every chain walked to its end mark, whatever its entry's size says,
    /// each cluster once -- so that every cluster a reader may follow is
    /// reached -- and each directory's entries read from no more clusters
    /// than a directory may have.
    ///
    /// # Errors
    ///
    /// [`Error::Damaged`] where a chain runs into a cluster walked before --
    /// two entries on one chain, or a loop: what is reached there cannot be
    /// told from what is not, and the transaction is refused -- and
    /// [`Error::Io`].
    fn read(
        medium: &dyn Medium,
        (at, geometry, root): (u64, &Geometry, u32),
        table: &[u32],
        within: u32,
    ) -> Result<Self, Error> {
        let mut tree = Self {
            records: Vec::new(),
            by_first: BTreeMap::new(),
            reached: Clusters::of(within + FIRST_CLUSTER),
            largest: Vec::new(),
        };
        let cluster = geometry.cluster;
        let most = usize::try_from(DIRECTORY_LARGEST / u64::from(cluster)).unwrap_or(usize::MAX);
        let mut waiting = vec![(String::new(), root)];
        while let Some((path, first)) = waiting.pop() {
            let (mut chain, end) = followed(table, within, first, u64::MAX, &mut tree.reached);
            crossed(&path, end)?;
            let damage = if chain.is_empty() {
                Some("its first cluster is none the volume has")
            } else if chain.len() > most {
                Some("it is longer than FAT lets a directory be")
            } else if end == End::Outside {
                Some("its chain runs past the volume")
            } else {
                None
            };
            chain.truncate(most);
            let each = cluster as usize;
            let mut bytes = vec![0u8; chain.len() * each];
            for (part, number) in bytes.chunks_mut(each).zip(&chain) {
                medium
                    .load(part, at + geometry.cluster_at(*number))
                    .map_err(Error::Io)?;
            }
            let entries = bytes.as_chunks::<32>().0.to_vec();
            for listed in entry::held(&entries) {
                if listed.entry.dot() || listed.entry.label() {
                    continue;
                }
                let named = join(&path, &listed.name());
                if listed.entry.directory() {
                    waiting.push((named, listed.entry.first()));
                    continue;
                }
                let (walked, end) = followed(
                    table,
                    within,
                    listed.entry.first(),
                    u64::MAX,
                    &mut tree.reached,
                );
                crossed(&named, end)?;
                tree.counted(named, u32::try_from(walked.len()).unwrap_or(u32::MAX));
            }
            tree.by_first.insert(first, tree.records.len());
            tree.records.push(Record {
                path,
                first,
                chain,
                entries,
                damage,
            });
        }
        Ok(tree)
    }

    /// `path`, a file of `clusters` clusters, among the largest where it is
    /// one of them.
    fn counted(&mut self, path: String, clusters: u32) {
        if clusters == 0 {
            return;
        }
        let at = self.largest.partition_point(|(_, held)| *held >= clusters);
        if at < NAMED_HOLDERS {
            self.largest.insert(at, (path, clusters));
            self.largest.truncate(NAMED_HOLDERS);
        }
    }
}

/// Refused where the chain of the entry at `path` ended at `end` in a
/// cluster walked before.
fn crossed(path: &str, end: End) -> Result<(), Error> {
    if end == End::Reached {
        return Err(Error::Damaged {
            path: path.to_owned(),
            why: "its chain runs into a cluster another chain, or its own, holds",
        });
    }
    Ok(())
}

/// The chain from `first` as `table` links it, within the volume's
/// `within` clusters, at most `most` of them, each marked in `reached`;
/// and how its walk ended.
fn followed(
    table: &[u32],
    within: u32,
    first: u32,
    most: u64,
    reached: &mut Clusters,
) -> (Vec<u32>, End) {
    let mut chain = Vec::new();
    let mut cluster = first;
    while (FIRST_CLUSTER..=KIND.last_cluster()).contains(&cluster) {
        if chain.len() as u64 == most {
            return (chain, End::Most);
        }
        if cluster - FIRST_CLUSTER >= within {
            return (chain, End::Outside);
        }
        if !reached.put(cluster) {
            return (chain, End::Reached);
        }
        chain.push(cluster);
        cluster = table[cluster as usize] & KIND.mask();
    }
    (chain, End::Ended)
}

/// Copy `copy` of the table of the volume `geometry` describes, at `at` on
/// `medium`, whole -- within the volume's bytes, as its tables lie before
/// its clusters -- read a mebibyte at a time: the entries past its clusters
/// kept as they are where a block of them is written.
fn table(medium: &dyn Medium, at: u64, geometry: &Geometry, copy: u32) -> Result<Vec<u32>, Error> {
    const PIECE: usize = 1 << 20;
    let needed = usize::try_from(geometry.table_bytes()).unwrap_or(usize::MAX);
    let start = at + geometry.table_at + u64::from(copy) * geometry.table_bytes();
    let mut entries = Vec::with_capacity(needed / 4);
    let mut piece = vec![0u8; needed.min(PIECE)];
    for from in (0..needed).step_by(PIECE) {
        let piece = &mut piece[..(needed - from).min(PIECE)];
        medium.load(piece, start + from as u64).map_err(Error::Io)?;
        entries.extend(
            piece
                .as_chunks::<4>()
                .0
                .iter()
                .map(|entry| u32::from_le_bytes(*entry)),
        );
    }
    Ok(entries)
}

/// An item of the entries `raw` -- the pieces of a long name, then its
/// own -- at `slots`, being `body`.
fn item_of(raw: Vec<[u8; 32]>, slots: Option<Vec<usize>>, body: Body<'_>) -> Item<'_> {
    let own = entry::Entry(raw.last().copied().unwrap_or([0; 32])).own();
    let long = entry::held(&raw).last().and_then(|listed| listed.long);
    Item {
        own,
        long,
        raw,
        slots,
        body,
    }
}

/// The index of the entry that ends `raw`: the first beginning with
/// nought, or its length.
fn ended(raw: &[[u8; 32]]) -> usize {
    raw.iter()
        .position(|one| one[0] == entry::END)
        .unwrap_or(raw.len())
}

/// `components`' last, and those before it.
fn split_last(components: &[String]) -> (&str, &[String]) {
    // A path within the scope has a component at least.
    static NONE: String = String::new();
    let (last, before) = components.split_last().unwrap_or((&NONE, components));
    (last, before)
}

/// `name` in the directory at `path`.
fn join(path: &str, name: &str) -> String {
    if path.is_empty() {
        name.to_owned()
    } else {
        format!("{path}/{name}")
    }
}

/// The runs of consecutive numbers in `clusters`: where each starts among
/// them and how long it is.
fn runs(clusters: &[u32]) -> Vec<(usize, usize)> {
    let mut out: Vec<(usize, usize)> = Vec::new();
    for (index, cluster) in clusters.iter().enumerate() {
        match out.last_mut() {
            Some((start, length))
                if u64::from(clusters[*start]) + *length as u64 == u64::from(*cluster) =>
            {
                *length += 1;
            }
            _ => out.push((index, 1)),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{Body, item_of};

    /// Verifies: REQ-BOOT-195. Technique: boundary. Oracle: specification.
    #[test]
    fn an_item_of_no_entries_has_no_own_entry_to_point() {
        let mut item = item_of(Vec::new(), None, Body::Kept);
        item.pointed(5, 7);
        assert_eq!(item.raw, Vec::<[u8; 32]>::new());
        let mut one = item_of(vec![[0x41; 32]], None, Body::Kept);
        one.pointed(5, 7);
        assert_eq!(one.short().first(), 5);
        assert_eq!(one.short().size(), 7);
    }
}
