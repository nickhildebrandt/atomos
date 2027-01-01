// SPDX-License-Identifier: Apache-2.0

//! A FAT volume written whole: a tree of files, or nothing -- an empty
//! volume is what `mkfs` makes.
//!
//! What firmware reads is one of these: an EFI System Partition with
//! `/EFI/BOOT/BOOTX64.EFI` on it, the UKIs under `/EFI/ATOMOS/` and the
//! entries in `/loader/entries/` by which systemd-boot starts them
//! (decision 0061, roadmap M8.32), written as [`Format::ESP`] says. And so is
//! FAT12, FAT16 or FAT32 of any size FAT has, its kind and its cluster
//! chosen by Microsoft's FAT specification's own tables (fatgen103,
//! "FAT Type Determination" and the `DskTableFAT16`/`DskTableFAT32` it
//! gives) where the format leaves them open.
//!
//! - **Names as they are written** ([`names::spelled`]): an eight-and-three
//!   name in upper case as one, `EFI`, `BOOT`, `BOOTX64.EFI`; any other --
//!   a version's UKI, `atomos_20261209t0130z.efi` -- as a long name beside
//!   an alias of its directory's own. A name of neither kind is refused
//!   rather than shortened: the firmware looks for an exact path, and a
//!   silently truncated one is a machine that does not boot.
//! - **Written once, whole.** A volume is assembled in memory and handed
//!   on, like everything else here ([decision
//!   0010](../../../docs/decisions/0010-the-tree-is-data.md)) -- as the pieces
//!   that hold anything, with the files' contents borrowed. An ESP is a
//!   gibibyte and holds a few files of a hundred megabytes; the rest is
//!   zeros nobody needs to hold. What changes a volume another made, in
//!   place, is [`crate::edit`].
//! - **No free-space bookkeeping.** Clusters are handed out in order, once.
//! - **Written clean.** A volume written here was never held, and says so
//!   where a reader looks ([`crate::boot::State::CLEAN`]).
//! - **In the disk's own sectors.** A FAT's sector is the disk's logical
//!   sector: 512 bytes, or 4096 on a disk of native 4096-byte sectors, where
//!   a FAT of 512 is one no reader mounts. An ESP's cluster is four
//!   kibibytes either way -- eight sectors, or one -- so the two volumes hold
//!   the same files in the same clusters, and differ only in what they count
//!   in.
//! - **Room for the machine record.** An ESP's volume keeps four mebibytes
//!   in its reserved sectors before its first table and ends four mebibytes
//!   before its partition does ([`Room::MachineRecord`]): the ESP's machine
//!   record's two copies lie there, outside the tree, where no write of the
//!   file system reaches them (decision 0304 §3). The boot sector counts the
//!   volume alone; every reader takes the volume's length from it.
//! - **Where it lies on its disk.** The boot sector says how many sectors of
//!   the disk come before it (`BPB_HiddSec`): the partition's first sector,
//!   as the table places it. Firmware ignores it; a reader that checks a
//!   volume against its partition, as Windows' and `fsck.fat -v` do, finds
//!   it where it is.
//!
//! What is *not* optional is the arithmetic. A boot sector whose numbers
//! disagree with each other is a filesystem some firmware mounts and others
//! do not, which is the worst class of fault this project can ship -- so the
//! numbers are derived from one another here rather than written twice, and
//! the crate's own check ([`crate::check`]), `mdir`, `mtype`, `minfo` and
//! `fsck.fat` read the result in the tests.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashSet};

use crate::boot::{self, FIRST_CLUSTER, Kind, Sector};
use crate::entry;
use crate::names::{self, Spelling};

/// How a volume is made: its kind and its cluster, or neither, and its
/// label and serial number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Format {
    /// The kind, or none for the one fatgen103 gives a volume of its size.
    pub kind: Option<Kind>,
    /// The cluster, in bytes, or none for the one fatgen103's table gives.
    pub cluster: Option<u32>,
    /// The label its boot sector carries: eleven characters, padded with
    /// spaces; `NO NAME    ` for none (fatgen103). Any other label is
    /// written as the root directory's first entry too, as `mkfs.fat` writes
    /// it: where `blkid` and `fsck.fat` read a FAT volume's label.
    pub label: [u8; 11],
    /// Its serial number (`BS_VolID`), given rather than taken from a
    /// clock, so that one tree written twice is the same bytes.
    pub serial: u32,
    /// What of its partition it leaves to another than the file system.
    pub room: Room,
}

/// What of its partition a volume leaves outside its file system: the one
/// geometry of the room an ESP keeps for the machine record, laid by the
/// writer of every volume (decision 0304 §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Room {
    /// None: the volume is its whole partition, and keeps the reserved
    /// sectors its kind keeps.
    Whole,
    /// The ESP's machine record's: [`Room::reserved`] bytes kept in the
    /// reserved sectors, before the first table, where copy A lies, and the
    /// partition's last [`Room::beyond`] bytes past the volume's end, copy
    /// B's.
    MachineRecord,
}

impl Room {
    /// The bytes at the partition's start the volume keeps as reserved
    /// sectors at least: none beyond its kind's own, or four mebibytes --
    /// the boot sector, the file system information sector and the backup
    /// boot sector at sector six among them, and the machine record's copy A
    /// after them. Counted in the volume's sectors as `mkfs.fat -R` counts
    /// them: 8192 of 512 bytes, 1024 of 4096.
    #[must_use]
    pub const fn reserved(self) -> u32 {
        match self {
            Self::Whole => 0,
            Self::MachineRecord => 4 << 20,
        }
    }

    /// The bytes at the partition's end beyond the volume: none, or four
    /// mebibytes, the machine record's copy B.
    #[must_use]
    pub const fn beyond(self) -> u32 {
        match self {
            Self::Whole => 0,
            Self::MachineRecord => 4 << 20,
        }
    }
}

impl Format {
    /// The label the root directory names, its volume entry's: none where
    /// the volume has none (`NO NAME    `).
    fn volume_label(&self) -> Option<[u8; 11]> {
        (self.label != *b"NO NAME    ").then_some(self.label)
    }

    /// An EFI System Partition as atomos writes every one: FAT32 at
    /// clusters of four kibibytes, which is what every tool that makes an
    /// ESP chooses and what keeps the tables small, labelled `ATOMOS ESP`,
    /// and the machine record's room kept ([`Room::MachineRecord`]).
    pub const ESP: Self = Self {
        kind: Some(Kind::Fat32),
        cluster: Some(4_096),
        label: *b"ATOMOS ESP ",
        serial: 0x4154_4F4D,
        room: Room::MachineRecord,
    };
}

/// Where a volume lies and how large it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    /// The sectors of the disk before it, its partition's first.
    pub hidden: u32,
    /// How many sectors its partition has: the volume's, and what its
    /// format's [`Room`] leaves beyond it.
    pub sectors: u32,
    /// Its sector: the disk's logical one.
    pub sector: Sector,
}

/// A file to put on the filesystem.
#[derive(Debug, Clone, Copy)]
pub struct File<'a> {
    /// Where it goes, in components separated by `/` --
    /// `EFI/BOOT/BOOTX64.EFI`, `EFI/ATOMOS/atomos_20261209t0130z.efi`.
    pub path: &'a str,
    /// What is in it.
    pub contents: &'a [u8],
}

/// A volume, as the pieces of it that hold anything. Everything between them
/// is zero.
#[derive(Debug)]
pub struct Volume<'a> {
    /// How large its partition is, in bytes: the volume and, beyond it,
    /// what its format's [`Room`] leaves there, zeros here.
    pub bytes: u64,
    /// What is on it, in order and not overlapping: the tables and the
    /// directories as written here, and each file's contents as the caller's
    /// own bytes.
    pub pieces: Vec<Piece<'a>>,
}

impl Volume<'_> {
    /// The volume as one run of bytes, the way a disk holds it: every piece
    /// in its place and zeros between them. Nothing where it is larger than
    /// memory addresses.
    #[must_use]
    pub fn laid(&self) -> Option<Vec<u8>> {
        let mut out = vec![0u8; usize::try_from(self.bytes).ok()?];
        for piece in &self.pieces {
            let at = usize::try_from(piece.at).ok()?;
            out.get_mut(at..at.checked_add(piece.bytes.len())?)?
                .copy_from_slice(&piece.bytes);
        }
        Some(out)
    }
}

/// A written volume read as it lies, its pieces where they are and zeros
/// between them, without being laid out whole: what reads a volume back
/// where it was written, the check of every volume the tests write among
/// them. A read past its end is the error a file gives.
impl crate::medium::Source for Volume<'_> {
    fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error> {
        let end = at
            .checked_add(bytes.len() as u64)
            .filter(|end| *end <= self.bytes)
            .ok_or(std::io::ErrorKind::UnexpectedEof)?;
        bytes.fill(0);
        // The pieces are in order and do not overlap: from the last that
        // starts before the read ends, back to the first that ends after
        // it starts.
        let after = self.pieces.partition_point(|piece| piece.at < end);
        for piece in self.pieces[..after].iter().rev() {
            let stop = piece.at + piece.bytes.len() as u64;
            if stop <= at {
                break;
            }
            let start = at.max(piece.at);
            let into = usize::try_from(start - at).unwrap_or(usize::MAX);
            let from = usize::try_from(start - piece.at).unwrap_or(usize::MAX);
            let count = usize::try_from(stop.min(end) - start).unwrap_or(0);
            bytes[into..into + count].copy_from_slice(&piece.bytes[from..from + count]);
        }
        Ok(())
    }
}

/// One stretch of a volume that holds something.
#[derive(Debug)]
pub struct Piece<'a> {
    /// Where it starts, in bytes from the start of the volume.
    pub at: u64,
    /// What is there.
    pub bytes: Cow<'a, [u8]>,
}

atomos_error::error! {
    /// Why a filesystem could not be written.
    #[derive(Debug, PartialEq, Eq)]
    pub enum Error {
        /// A name that FAT cannot hold without inventing something.
        #[error(
            "{name:?} in {path:?} is not a name this writer will put on a FAT filesystem: {why}. \
             Firmware looks for an exact path, and a name that was quietly shortened is a machine \
             that does not boot"
        )]
        Name {
            /// The whole path.
            path: String,
            /// The component that is wrong.
            name: String,
            /// What is wrong with it.
            why: &'static str,
        },

        /// Two files, or a file and a directory, under one name.
        #[error("{path:?} is asked for twice, or is both a file and a directory")]
        Twice {
            /// The path.
            path: String,
        },

        /// A volume whose count of clusters is not its kind's.
        #[error(
            "a volume of {sectors} sector(s) holds {clusters} cluster(s), and {} has {} to {} -- \
             which is why an EFI partition has a floor rather than being as small as what is on it",
            kind.word(),
            kind.fewest_clusters(),
            kind.most_clusters()
        )]
        Clusters {
            /// The kind asked for, or the one its size gives.
            kind: Kind,
            /// How many sectors the volume has.
            sectors: u32,
            /// How many clusters that leaves.
            clusters: u32,
        },

        /// A cluster FAT does not have: no power of two sectors, or larger than
        /// 32 KiB.
        #[error(
            "clusters of {bytes} bytes on sectors of {sector}: FAT's cluster is a power of two \
             sectors of at most 32 KiB"
        )]
        Cluster {
            /// The cluster asked for.
            bytes: u32,
            /// The sector, in bytes.
            sector: u32,
        },

        /// The volume is too small for what is on it.
        #[error(
            "a volume of {sectors} sector(s) holds {clusters} cluster(s), and what is to go on it \
             needs {needed}"
        )]
        Full {
            /// How many sectors the volume has.
            sectors: u32,
            /// How many clusters that leaves.
            clusters: u32,
            /// How many the contents need.
            needed: u32,
        },

        /// A directory of more entries than FAT lets one have.
        #[error(
            "a directory's names take {entries} entries, and FAT lets a directory have at most 65536"
        )]
        Crowded {
            /// The entries its names take.
            entries: usize,
        },

        /// More names in a FAT12 or FAT16 root than its region holds.
        #[error("the root directory holds {most} entries, and its names take {entries}")]
        RootFull {
            /// The entries its names take.
            entries: usize,
            /// The most it holds.
            most: u32,
        },
    }
}

/// How many sectors are kept before the first FAT32 table: thirty-two, the
/// conventional number -- it leaves the boot sector, the file system
/// information sector, and the backup boot sector at sector six, with room
/// after them that every tool expects to be there. FAT12 and FAT16 keep one,
/// the boot sector, as fatgen103 says they should.
const FAT32_RESERVED: u16 = 32;

/// How many entries a FAT12 or FAT16 root holds: fatgen103's 512, "for
/// maximum compatibility".
const ROOT_ENTRIES: u16 = 512;

/// The most entries a directory has (fatgen103).
const MOST_ENTRIES: usize = 65_536;

/// Two copies of the allocation table, as every FAT has.
const TABLES: u8 = 2;

/// The largest cluster fatgen103 lets a volume have.
const LARGEST_CLUSTER: u32 = 32 << 10;

/// What a volume's numbers come to: the kind, the sectors kept before the
/// tables, the root's entries, the sector and the cluster, each table's
/// sectors and the clusters.
#[derive(Debug, Clone, Copy)]
struct Shape {
    kind: Kind,
    /// The volume's own sectors: its partition's, less what its format's
    /// [`Room`] leaves beyond it.
    sectors: u32,
    reserved: u16,
    root_entries: u16,
    /// The size of a sector, in bytes.
    sector: u32,
    /// How many sectors a cluster takes.
    per_cluster: u32,
    table_sectors: u32,
    clusters: u32,
}

impl Shape {
    /// Where a sector starts, in bytes. Counted in sectors a volume fits a
    /// `u32`; in bytes, past four gibibytes, it does not.
    fn byte(self, sector: u32) -> usize {
        usize::try_from(u64::from(sector) * u64::from(self.sector)).unwrap_or(usize::MAX)
    }

    /// How many sectors the root region takes: none on FAT32.
    fn root_sectors(self) -> u32 {
        (u32::from(self.root_entries) * 32).div_ceil(self.sector)
    }

    /// The first sector of the data area.
    fn data_start(self) -> u32 {
        u32::from(self.reserved) + u32::from(TABLES) * self.table_sectors + self.root_sectors()
    }

    /// A cluster, in bytes.
    fn cluster(self) -> u32 {
        self.per_cluster * self.sector
    }

    /// Where a cluster starts, in bytes from the start of the volume: the
    /// mapping the reader's is ([`boot::cluster_at`]).
    fn cluster_at(self, cluster: u32) -> u64 {
        boot::cluster_at(
            u64::from(self.data_start()) * u64::from(self.sector),
            self.cluster(),
            cluster,
        )
    }
}

/// How many sectors each table takes, and how many clusters a volume of
/// `sectors` sectors has, of `kind`, keeping `before` sectors before its
/// clusters besides its tables, at `per_cluster` sectors of `sector` bytes.
///
/// Every reader works the cluster count out from the space the tables leave
/// -- the sectors past the reserved ones, both tables and a FAT12 or FAT16
/// root, in whole clusters -- so that is the count, and the table is sized
/// to it: the smallest table that holds an entry for every cluster the space
/// beside it makes. Sizing the clusters first and the table after could
/// leave a cluster's worth of space unclaimed, which every reader then
/// counted as one more cluster than the table has an entry for. The more
/// sectors a table has, the fewer clusters beside it and the more entries
/// it holds, so the smallest that holds is found by halving.
fn geometry(
    sectors: u32,
    kind: Kind,
    before: u32,
    (sector, per_cluster): (u32, u32),
) -> (u32, u32) {
    let usable = sectors.saturating_sub(before);
    let beside = |table: u32| usable.saturating_sub(u32::from(TABLES) * table) / per_cluster;
    let holds = |table: u32| {
        kind.table_bytes(u64::from(beside(table)) + u64::from(FIRST_CLUSTER))
            <= u64::from(table) * u64::from(sector)
    };
    // A table of every usable sector holds whatever is left beside it,
    // which is nothing.
    let (mut low, mut high) = (0, usable);
    while low < high {
        let middle = low + (high - low) / 2;
        if holds(middle) {
            high = middle;
        } else {
            low = middle + 1;
        }
    }
    (high, beside(high))
}

/// The cluster fatgen103's table gives a volume of `bytes` bytes of `kind`,
/// in bytes; nothing for a volume too small for the kind, which the table
/// marks with nought. FAT12 has no table: its cluster is the smallest that
/// keeps its count within FAT12's.
fn chosen_cluster(kind: Kind, bytes: u64) -> Option<u32> {
    // In sectors of 512 bytes, as fatgen103's tables count.
    let small = bytes / 512;
    let table: &[(u64, u32)] = match kind {
        Kind::Fat12 => return Some(512),
        Kind::Fat16 => &[
            (8_400, 0),
            (32_680, 2),
            (262_144, 4),
            (524_288, 8),
            (1_048_576, 16),
            (2_097_152, 32),
            (4_194_304, 64),
        ],
        Kind::Fat32 => &[
            (66_600, 0),
            (532_480, 1),
            (16_777_216, 8),
            (33_554_432, 16),
            (67_108_864, 32),
            (u64::MAX, 64),
        ],
    };
    table
        .iter()
        .find(|(most, _)| small <= *most)
        .map(|(_, per_cluster)| per_cluster * 512)
        .filter(|cluster| *cluster != 0)
}

/// The kind fatgen103 gives a volume of `bytes` bytes: FAT12 up to the
/// 4.1 MB its FAT16 table begins at, FAT16 up to the 512 MiB past which it
/// says FAT32 is used, FAT32 above.
fn chosen_kind(bytes: u64) -> Kind {
    let small = bytes / 512;
    if small <= 8_400 {
        Kind::Fat12
    } else if small <= 1_048_576 {
        Kind::Fat16
    } else {
        Kind::Fat32
    }
}

/// The shape of a volume laid out as `layout` says, as `format` asks: on
/// its partition's sectors, less what its format's [`Room`] leaves beyond
/// it, its reserved sectors at least those the room keeps.
fn shaped(layout: Layout, format: &Format) -> Result<Shape, Error> {
    let sector = layout.sector.bytes();
    let sectors = layout
        .sectors
        .saturating_sub(format.room.beyond().div_ceil(sector));
    let bytes = u64::from(sectors) * u64::from(sector);
    let Some(kind) = format.kind else {
        // fatgen103's kind for the size -- or FAT12 where the sector leaves
        // fewer clusters than FAT16 has, as 4096 bytes do a volume of some
        // megabytes. FAT32's clusters, by fatgen103's table, are never
        // more than 4096 bytes below 16 GiB, the sector's largest, and
        // leave it its count from 512 MiB up, where it is chosen.
        let mut kind = chosen_kind(bytes);
        loop {
            let asked = Format {
                kind: Some(kind),
                ..*format
            };
            match shaped(layout, &asked) {
                Err(Error::Clusters { clusters, .. })
                    if kind == Kind::Fat16 && clusters < kind.fewest_clusters() =>
                {
                    kind = Kind::Fat12;
                }
                shaped => return shaped,
            }
        }
    };
    let (reserved, root_entries) = match kind {
        Kind::Fat32 => (FAT32_RESERVED, 0),
        Kind::Fat12 | Kind::Fat16 => (1, ROOT_ENTRIES),
    };
    // A room of four mebibytes is 8192 sectors at most, of 512 bytes.
    let kept = u16::try_from(format.room.reserved().div_ceil(sector)).unwrap_or(u16::MAX);
    let reserved = reserved.max(kept);
    let shape = |cluster: u32| -> Result<Shape, Error> {
        if !cluster.is_multiple_of(sector)
            || !(cluster / sector).is_power_of_two()
            || cluster > LARGEST_CLUSTER
        {
            return Err(Error::Cluster {
                bytes: cluster,
                sector,
            });
        }
        let per_cluster = cluster / sector;
        let root_sectors = (u32::from(root_entries) * 32).div_ceil(sector);
        let (table_sectors, clusters) = geometry(
            sectors,
            kind,
            u32::from(reserved) + root_sectors,
            (sector, per_cluster),
        );
        let fits = (kind.fewest_clusters()..=kind.most_clusters()).contains(&clusters);
        if !fits {
            return Err(Error::Clusters {
                kind,
                sectors,
                clusters,
            });
        }
        Ok(Shape {
            kind,
            sectors,
            reserved,
            root_entries,
            sector,
            per_cluster,
            table_sectors,
            clusters,
        })
    };
    if let Some(cluster) = format.cluster {
        return shape(cluster);
    }
    // fatgen103's cluster, never smaller than a sector -- and where that
    // leaves more clusters than the kind has, as FAT12's table has no
    // cluster for and a sector of 4096 bytes may, the smallest larger one
    // that keeps its count the kind's.
    let mut cluster = chosen_cluster(kind, bytes).map_or(sector, |cluster| cluster.max(sector));
    loop {
        match shape(cluster) {
            Err(Error::Clusters { clusters, .. })
                if clusters > kind.most_clusters() && cluster < LARGEST_CLUSTER =>
            {
                cluster *= 2;
            }
            shaped => return shaped,
        }
    }
}

/// A name as the entries that carry it: the eleven characters of its own
/// entry, and the pieces of a long name before it.
type Spelled = ([u8; 11], Vec<[u8; 32]>);

/// One directory, as it is being assembled.
#[derive(Debug, Default)]
struct Directory<'a> {
    /// Subdirectories by name, in name order so that two identical inputs
    /// produce identical bytes (§13).
    directories: BTreeMap<String, Directory<'a>>,
    /// Files by name, likewise: the caller's bytes, not a copy of them,
    /// or the few a layout makes itself -- a boot entry's text.
    files: BTreeMap<String, Cow<'a, [u8]>>,
    /// Every name of both, in small letters: FAT matches a name in any
    /// case, and a directory of many names is asked once, not name by name.
    folded: BTreeSet<String>,
}

impl<'a> Directory<'a> {
    /// Put a file at a path, making the directories above it.
    ///
    /// The path arrives split into the first component and the rest, so that
    /// "a path with no components" is not a case this has to answer: it cannot
    /// be expressed, and [`components`] refuses it before anything gets here.
    fn insert(
        &mut self,
        whole: &str,
        name: &str,
        rest: &[String],
        contents: Cow<'a, [u8]>,
    ) -> Result<(), Error> {
        let twice = || Error::Twice {
            path: whole.to_owned(),
        };
        // FAT matches a name in any case: two that differ only in theirs are
        // one name.
        let folded = name.to_ascii_lowercase();
        let own = self.directories.contains_key(name) || self.files.contains_key(name);
        if !own && self.folded.contains(&folded) {
            return Err(twice());
        }
        self.folded.insert(folded);
        match rest.split_first() {
            // The last component: the file itself.
            None => {
                if self.directories.contains_key(name) || self.files.contains_key(name) {
                    return Err(twice());
                }
                self.files.insert(name.to_owned(), contents);
                Ok(())
            }
            // A component with more after it: a directory, unless somebody has
            // already asked for a file of that name.
            Some((next, further)) => {
                if self.files.contains_key(name) {
                    return Err(twice());
                }
                self.directories
                    .entry(name.to_owned())
                    .or_default()
                    .insert(whole, next, further, contents)
            }
        }
    }

    /// How many clusters everything under this directory needs, and its own
    /// where it has clusters -- every directory but a FAT12 or FAT16 root.
    ///
    /// `root` because the root directory has no `.` and `..` -- and an empty
    /// entry before a real one means *end of directory* to every reader, so
    /// the two slots cannot simply be left blank -- but the volume's label
    /// where it has one, which `labelled` says.
    fn clusters(&self, (root, labelled): (bool, bool), shape: Shape) -> u32 {
        let own = if root && shape.kind != Kind::Fat32 {
            0
        } else {
            let first = if root { usize::from(labelled) } else { 2 };
            own_clusters(first + self.entries(), shape)
        };
        let below: u32 = self
            .directories
            .values()
            .map(|directory| directory.clusters((false, false), shape))
            .sum();
        let files: u32 = self
            .files
            .values()
            .map(|contents| {
                u32::try_from(contents.len())
                    .unwrap_or(u32::MAX)
                    .div_ceil(shape.cluster())
            })
            .sum();
        own + below + files
    }

    /// How many entries its names take, their long names' pieces included.
    fn entries(&self) -> usize {
        self.spellings().map(|spelling| spelling.entries()).sum()
    }

    /// Its names' spellings, directories first and then files, each in name
    /// order. Every name was spelled once already, by [`components`].
    fn spellings(&self) -> impl Iterator<Item = Spelling> + '_ {
        self.directories
            .keys()
            .chain(self.files.keys())
            .filter_map(|name| names::spelled(name))
    }

    /// Each of its names as the entries that carry it, in the order of
    /// [`Self::spellings`]: the eleven characters of its own entry -- the
    /// name itself, or the alias of a long one -- and the pieces of a long
    /// name before it.
    ///
    /// # Errors
    ///
    /// [`Error::Crowded`] for a directory of more entries than FAT lets one
    /// have, its `dots` -- `.` and `..`, which every directory but the root
    /// has -- among them, which is what would leave a long name no alias.
    fn spelled(&self, dots: usize) -> Result<Vec<Spelled>, Error> {
        let entries = dots + self.entries();
        if entries > MOST_ENTRIES {
            return Err(Error::Crowded { entries });
        }
        let spellings: Vec<Spelling> = self.spellings().collect();
        let mut taken: HashSet<[u8; 11]> = spellings
            .iter()
            .filter_map(|spelling| match spelling {
                Spelling::Short(short) => Some(*short),
                Spelling::Long(_) => None,
            })
            .collect();
        spellings
            .into_iter()
            .map(|spelling| match spelling {
                Spelling::Short(short) => Ok((short, Vec::new())),
                Spelling::Long(long) => {
                    let crowded = Error::Crowded { entries };
                    let alias = long
                        .alias(|candidate| taken.contains(candidate))
                        .ok_or(crowded)?;
                    taken.insert(alias);
                    Ok((alias, long.pieces(&alias)))
                }
            })
            .collect()
    }
}

/// How many clusters a directory of `entries` entries takes: one at least.
fn own_clusters(entries: usize, shape: Shape) -> u32 {
    u32::try_from(entries * 32)
        .unwrap_or(u32::MAX)
        .div_ceil(shape.cluster())
        .max(1)
}

/// Write a FAT volume of `files`, laid out as `layout` says, as `format`
/// asks: [`Format::ESP`] for the one firmware reads.
///
/// # Errors
///
/// [`Error::Name`] for a path FAT cannot hold, [`Error::Twice`] for one asked
/// for twice, [`Error::Clusters`] and [`Error::Cluster`] for a volume whose
/// size or cluster leave no volume of its kind, [`Error::Full`] for one that
/// cannot hold the contents, and [`Error::RootFull`] for a FAT12 or FAT16
/// root of more names than it holds.
pub fn write<'a>(files: &[File<'a>], layout: Layout, format: &Format) -> Result<Volume<'a>, Error> {
    written(
        files
            .iter()
            .map(|file| (file.path, Cow::Borrowed(file.contents))),
        layout,
        format,
    )
}

/// [`write()`], of each path and what is in it: a path that need not live as
/// long as what the volume borrows -- a version's UKI's, made where the disk
/// is laid out -- and contents borrowed or made there: its boot entries'.
///
/// # Errors
///
/// As [`write()`].
pub fn written<'a, 'p>(
    files: impl Iterator<Item = (&'p str, Cow<'a, [u8]>)>,
    layout: Layout,
    format: &Format,
) -> Result<Volume<'a>, Error> {
    let mut root = Directory::default();
    for (path, contents) in files {
        let (first, rest) = components(path)?;
        root.insert(path, &first, &rest, contents)?;
    }
    let shape = shaped(layout, format)?;
    let label = format.volume_label();
    let needed = root.clusters((true, label.is_some()), shape);
    if shape.clusters < needed {
        return Err(Error::Full {
            sectors: layout.sectors,
            clusters: shape.clusters,
            needed,
        });
    }
    let root_entries = usize::from(label.is_some()) + root.entries();
    if shape.kind != Kind::Fat32 && root_entries > usize::from(shape.root_entries) {
        return Err(Error::RootFull {
            entries: root_entries,
            most: u32::from(shape.root_entries),
        });
    }

    // The reserved sectors, both tables and a FAT12 or FAT16 root: the part
    // of the volume before the first cluster, which is written here whole.
    let mut head = vec![0u8; shape.byte(shape.data_start())];
    let mut table = vec![0u32; (shape.clusters + FIRST_CLUSTER) as usize];
    // The media byte, every bit above it set; and an end of chain.
    table[0] = shape.kind.mask() & !0x07;
    table[1] = shape.kind.end();

    // A FAT32 root is the first cluster, and everything else follows it in
    // the order the names sort in.
    let mut next = FIRST_CLUSTER;
    let mut pieces = Vec::new();
    let mut laying = Laying {
        next: &mut next,
        table: &mut table,
        pieces: &mut pieces,
        shape,
        label,
    };
    if shape.kind == Kind::Fat32 {
        laying.lay_out(&root, None)?;
    } else {
        let entries = laying.entries_of(&root, None, None)?;
        let at = shape.byte(u32::from(shape.reserved) + u32::from(TABLES) * shape.table_sectors);
        head[at..at + entries.len()].copy_from_slice(&entries);
    }

    boot_sector(&mut head, layout, shape, format);
    if shape.kind == Kind::Fat32 {
        information_sector(&mut head, shape, next);
    }

    // Both copies, because a FAT has two and a tool that reads the second one
    // has to find the same thing.
    let entries_bytes =
        usize::try_from(shape.kind.table_bytes(table.len() as u64)).unwrap_or(usize::MAX);
    let mut packed = vec![0u8; entries_bytes];
    for (cluster, value) in (0u32..).zip(&table) {
        shape.kind.set(&mut packed, cluster, *value);
    }
    for copy in 0..u32::from(TABLES) {
        let at = shape.byte(u32::from(shape.reserved) + copy * shape.table_sectors);
        head[at..at + packed.len()].copy_from_slice(&packed);
    }

    pieces.push(Piece {
        at: 0,
        bytes: Cow::Owned(head),
    });
    // A directory's entries are known only after what is below it is laid
    // out, so the pieces arrive out of order.
    pieces.sort_by_key(|piece| piece.at);
    Ok(Volume {
        bytes: u64::from(layout.sectors) * u64::from(shape.sector),
        pieces,
    })
}

/// What a volume's clusters are being handed out to.
struct Laying<'v, 'a> {
    /// The next cluster nothing has been put in.
    next: &'v mut u32,
    table: &'v mut [u32],
    pieces: &'v mut Vec<Piece<'a>>,
    shape: Shape,
    /// The volume's label the root directory names first, if it has one.
    label: Option<[u8; 11]>,
}

impl<'a> Laying<'_, 'a> {
    /// Write a directory's own cluster chain and everything under it: its
    /// first cluster. `up` is what its `..` points at -- nought for a
    /// directory in the root, which is how FAT spells "the root" whatever
    /// cluster the root occupies -- and nothing for the root itself, which
    /// has no `.` and `..`.
    fn lay_out(&mut self, directory: &Directory<'a>, up: Option<u32>) -> Result<u32, Error> {
        let first = *self.next;
        let first_entries = match up {
            Some(_) => 2,
            None => usize::from(self.label.is_some()),
        };
        let own = own_clusters(first_entries + directory.entries(), self.shape);
        *self.next += own;
        chain(self.table, first, own, self.shape.kind);
        let written = self.entries_of(directory, Some(first), up)?;
        self.pieces.push(Piece {
            at: self.shape.cluster_at(first),
            bytes: Cow::Owned(written),
        });
        Ok(first)
    }

    /// The entries of `directory`, its children laid out first so that their
    /// first clusters are known when the entries that point at them are
    /// written. `first` is the directory's first cluster -- nothing for a
    /// FAT12 or FAT16 root, which has none -- and `up` what its `..` points
    /// at, as [`Self::lay_out`] has it.
    fn entries_of(
        &mut self,
        directory: &Directory<'a>,
        first: Option<u32>,
        up: Option<u32>,
    ) -> Result<Vec<u8>, Error> {
        let mut written: Vec<[u8; 32]> = Vec::new();
        if let (Some(first), Some(up)) = (first, up) {
            written.push(entry::made(b".          ", true, first, 0));
            written.push(entry::made(b"..         ", true, up, 0));
        }
        // The root's first entry names the volume, where it has a label: the
        // label as its name, the attribute of a volume's label alone, no
        // cluster and no size.
        if let (None, Some(label)) = (up, self.label) {
            let mut labelled = entry::made(&label, false, 0, 0);
            labelled[11] = entry::VOLUME_LABEL;
            written.push(labelled);
        }
        // A child of the root points at nought, any other at its parent.
        let below_up = match up {
            None => 0,
            Some(_) => first.unwrap_or(0),
        };
        // Spelled in the order laid out: the directories, then the files.
        let dots = if first.is_some() && up.is_some() {
            2
        } else {
            usize::from(up.is_none() && self.label.is_some())
        };
        let mut spelled = directory.spelled(dots)?.into_iter();
        for (below, (short, before)) in directory.directories.values().zip(spelled.by_ref()) {
            let at = self.lay_out(below, Some(below_up))?;
            written.extend(before);
            written.push(entry::made(&short, true, at, 0));
        }
        for (contents, (short, before)) in directory.files.values().zip(spelled) {
            let clusters = u32::try_from(contents.len())
                .unwrap_or(u32::MAX)
                .div_ceil(self.shape.cluster());
            // An empty file has no cluster at all, and says so with cluster zero:
            // the specification's rule, and what a checker truncates a chain to
            // when it finds one on a file of no bytes.
            let at = if clusters == 0 { 0 } else { *self.next };
            if clusters != 0 {
                *self.next += clusters;
                chain(self.table, at, clusters, self.shape.kind);
                self.pieces.push(Piece {
                    at: self.shape.cluster_at(at),
                    bytes: contents.clone(),
                });
            }
            written.extend(before);
            written.push(entry::made(
                &short,
                false,
                at,
                u32::try_from(contents.len()).unwrap_or(u32::MAX),
            ));
        }
        Ok(written.concat())
    }
}

/// Mark a run of clusters as one chain.
fn chain(table: &mut [u32], first: u32, count: u32, kind: Kind) {
    for step in 0..count {
        let at = (first + step) as usize;
        table[at] = if step + 1 == count {
            kind.end()
        } else {
            first + step + 1
        };
    }
}

/// The boot sector -- and on FAT32 the backup copy every tool looks for at
/// sector six -- a sector of the volume's size, its fields in the first 512
/// bytes and the signature at byte 510 whatever the size, as the
/// specification places it.
fn boot_sector(image: &mut [u8], layout: Layout, shape: Shape, format: &Format) {
    let mut boot = vec![0u8; shape.byte(1)];
    let fat32 = shape.kind == Kind::Fat32;
    // A jump instruction past the fields and an OEM name: firmware does not
    // run this, and a filesystem without them is one some tools refuse to
    // look at.
    boot[..3].copy_from_slice(&[0xEB, if fat32 { 0x58 } else { 0x3C }, 0x90]);
    boot[3..11].copy_from_slice(b"atomos  ");
    let bytes = u16::try_from(shape.sector).unwrap_or(u16::MAX);
    boot[11..13].copy_from_slice(&bytes.to_le_bytes());
    boot[13] = u8::try_from(shape.per_cluster).unwrap_or(u8::MAX);
    boot[14..16].copy_from_slice(&shape.reserved.to_le_bytes());
    boot[16] = TABLES;
    boot[17..19].copy_from_slice(&shape.root_entries.to_le_bytes());
    // The 16-bit count where the count fits it and the volume is no FAT32
    // one, the 32-bit one otherwise.
    let small = u16::try_from(shape.sectors).ok().filter(|_| !fat32);
    boot[19..21].copy_from_slice(&small.unwrap_or(0).to_le_bytes());
    boot[21] = 0xF8;
    let table16 = u16::try_from(shape.table_sectors).ok().filter(|_| !fat32);
    boot[22..24].copy_from_slice(&table16.unwrap_or(0).to_le_bytes());
    boot[24..26].copy_from_slice(&32u16.to_le_bytes());
    boot[26..28].copy_from_slice(&2u16.to_le_bytes());
    // BPB_HiddSec: the sectors of the disk before the partition.
    boot[28..32].copy_from_slice(&layout.hidden.to_le_bytes());
    if small.is_none() {
        boot[32..36].copy_from_slice(&shape.sectors.to_le_bytes());
    }
    // The extended fields: after FAT32's own, at 64, or at 36.
    let extended = if fat32 {
        boot[36..40].copy_from_slice(&shape.table_sectors.to_le_bytes());
        boot[44..48].copy_from_slice(&FIRST_CLUSTER.to_le_bytes());
        boot[48..50].copy_from_slice(&1u16.to_le_bytes());
        boot[50..52].copy_from_slice(&6u16.to_le_bytes());
        64
    } else {
        36
    };
    boot[extended] = 0x80;
    boot[extended + 2] = 0x29;
    boot[extended + 3..extended + 7].copy_from_slice(&format.serial.to_le_bytes());
    boot[extended + 7..extended + 18].copy_from_slice(&format.label);
    let mut word = *b"        ";
    word[..5].copy_from_slice(shape.kind.word().as_bytes());
    boot[extended + 18..extended + 26].copy_from_slice(&word);
    boot[510] = 0x55;
    boot[511] = 0xAA;

    image[..boot.len()].copy_from_slice(&boot);
    if fat32 {
        let backup = shape.byte(6);
        image[backup..backup + boot.len()].copy_from_slice(&boot);
    }
}

/// The file system information sector, which says what is free: the second
/// of a FAT32 volume, its fields in the first 512 bytes of it as the
/// specification places them whatever the size. `used` is the next cluster
/// nothing has been put in, so what is free is everything from there on.
fn information_sector(image: &mut [u8], shape: Shape, used: u32) {
    let mut sector = vec![0u8; shape.byte(1)];
    sector[..4].copy_from_slice(&0x4161_5252u32.to_le_bytes());
    sector[484..488].copy_from_slice(&0x6141_7272u32.to_le_bytes());
    sector[488..492].copy_from_slice(&(shape.clusters + FIRST_CLUSTER - used).to_le_bytes());
    // Where none is free, no hint (fatgen103: 0xFFFFFFFF).
    let hint = if used < shape.clusters + FIRST_CLUSTER {
        used
    } else {
        u32::MAX
    };
    sector[492..496].copy_from_slice(&hint.to_le_bytes());
    sector[508..512].copy_from_slice(&0xAA55_0000u32.to_le_bytes());

    let at = shape.byte(1);
    image[at..at + sector.len()].copy_from_slice(&sector);
}

/// The components of a path, each one a name FAT can hold as it is written.
///
/// The first and the rest, rather than a list that might be empty: the check for
/// a path that names nothing is what produces the first component, so no caller
/// and no branch here has to answer a case that cannot arise.
fn components(path: &str) -> Result<(String, Vec<String>), Error> {
    let named = |name: &str, why: &'static str| Error::Name {
        path: path.to_owned(),
        name: name.to_owned(),
        why,
    };

    let mut parts = path.split('/').filter(|part| !part.is_empty());
    let Some(first) = parts.next() else {
        return Err(named(path, "it names nothing"));
    };
    let rest: Vec<&str> = parts.collect();

    for part in std::iter::once(first).chain(rest.iter().copied()) {
        if names::spelled(part).is_none() {
            return Err(named(
                part,
                "a name is one to 255 characters of letters, digits, `.`, `_`, `+` and `-`, \
                 neither beginning nor ending with a dot",
            ));
        }
    }

    Ok((
        first.to_owned(),
        rest.into_iter().map(str::to_owned).collect(),
    ))
}

#[cfg(test)]
mod tests {
    use super::{
        Format, Kind, Layout, Room, Shape, boot_sector, chosen_cluster, chosen_kind, geometry,
        shaped,
    };
    use crate::boot::{FIRST_CLUSTER, Geometry, Sector};

    /// The ESP's shape on `sectors` sectors of `sector`.
    fn esp(sectors: u32, sector: Sector) -> Shape {
        shaped(
            Layout {
                hidden: 2_048,
                sectors,
                sector,
            },
            &Format::ESP,
        )
        .expect("an ESP")
    }

    /// Verifies: REQ-BOOT-241. Technique: partition. Oracle: specification.
    #[test]
    fn the_esp_holds_two_boot_images_of_five_hundred_mebibytes_and_its_directories() {
        // Q-403: one gibibyte, for the UKIs of both slots -- a kernel, a small
        // initramfs and a command line, about a hundred megabytes each -- and
        // the ESP's atomos files; five hundred mebibytes each is room five
        // times over, beside the root, EFI, BOOT and atomos, a cluster each.
        // The same on a disk of either sector size.
        for sector in [Sector::Bytes512, Sector::Bytes4096] {
            let sectors = u32::try_from((1u64 << 30) / u64::from(sector.bytes())).expect("a u32");
            let shape = esp(sectors, sector);
            let image = (500u64 << 20).div_ceil(4_096);
            let needed = 2 * image + 4;
            assert!(u64::from(shape.clusters) >= needed, "{sector:?}");
        }
    }

    /// Verifies: REQ-BOOT-247. Technique: boundary (each sector size, and
    /// the room against none). Oracle: specification (decision 0304 §3).
    #[test]
    fn the_esp_s_shape_keeps_the_machine_record_s_room_and_no_other_does() {
        for (sector, kept) in [(Sector::Bytes512, 8_192), (Sector::Bytes4096, 1_024)] {
            let sectors = u32::try_from((1u64 << 30) / u64::from(sector.bytes())).expect("a u32");
            let shape = esp(sectors, sector);
            assert_eq!(
                (shape.reserved, shape.sectors),
                (kept, sectors - u32::from(kept))
            );
            assert_eq!(shape.byte(u32::from(shape.reserved)), 4 << 20, "{sector:?}");
            let whole = shaped(
                Layout {
                    hidden: 2_048,
                    sectors,
                    sector,
                },
                &Format {
                    room: Room::Whole,
                    ..Format::ESP
                },
            )
            .expect("a volume");
            assert_eq!((whole.reserved, whole.sectors), (32, sectors), "{sector:?}");
        }
        assert_eq!(
            (Room::Whole.reserved(), Room::Whole.beyond()),
            (0, 0),
            "nothing kept"
        );
    }

    /// Verifies: REQ-BOOT-241. Technique: boundary. Oracle: specification.
    #[test]
    fn a_sector_past_four_gibibytes_is_where_it_is() {
        // Counted in sectors a volume fits a u32; in bytes it does not, and a
        // multiplication in u32 wrapped round to the start of the volume.
        let small = esp(1 << 20, Sector::Bytes512);
        assert_eq!(small.byte(8_388_608), 4 * 1024 * 1024 * 1024);
        assert_eq!(small.byte(1), 512);
        let large = esp(1 << 18, Sector::Bytes4096);
        assert_eq!(large.byte(1_048_576), 4 * 1024 * 1024 * 1024);
        assert_eq!(large.byte(1), 4096);
        assert_eq!((small.per_cluster, large.per_cluster), (8, 1));
    }

    /// Verifies: REQ-BOOT-241. Technique: partition. Oracle: specification.
    #[test]
    fn the_cluster_to_sector_mapping_is_fatgen103_s() {
        // fatgen103: FirstSectorofCluster = ((N - 2) * BPB_SecPerClus) +
        // FirstDataSector. (sectors, sector, cluster, its first byte)
        let small = esp(1 << 20, Sector::Bytes512);
        let large = esp(1 << 17, Sector::Bytes4096);
        for (shape, cluster) in [
            (small, 2),
            (small, 3),
            (small, 1_000),
            (large, 2),
            (large, 77),
        ] {
            let first_sector = u64::from(cluster - FIRST_CLUSTER) * u64::from(shape.per_cluster)
                + u64::from(shape.data_start());
            assert_eq!(
                shape.cluster_at(cluster),
                first_sector * u64::from(shape.sector)
            );
        }
        // On a FAT16 volume the root region lies between the tables and the
        // first cluster: 512 entries, 32 sectors of 512 bytes.
        let fat16 = shaped(
            Layout {
                hidden: 0,
                sectors: 200_000,
                sector: Sector::Bytes512,
            },
            &Format {
                kind: None,
                cluster: None,
                label: *b"NO NAME    ",
                serial: 0,
                room: Room::Whole,
            },
        )
        .expect("a FAT16 volume");
        assert_eq!(fat16.kind, Kind::Fat16);
        assert_eq!(fat16.root_sectors(), 32);
        assert_eq!(fat16.data_start(), 1 + 2 * fat16.table_sectors + 32);
        assert_eq!(fat16.cluster_at(2), u64::from(fat16.data_start()) * 512);
    }

    /// Verifies: REQ-BOOT-241, REQ-BOOT-242. Technique: decision-table. Oracle: relation.
    #[test]
    fn the_writer_puts_each_cluster_where_the_reader_s_numbers_find_it() {
        // Each kind at sectors of 512 and 4096 bytes, a sector a cluster:
        // clusters 2, 3 and the last start where the boot sector the writer
        // writes makes the reader put them.
        for (kind, sectors) in [
            (Kind::Fat12, 4_000),
            (Kind::Fat16, 5_000),
            (Kind::Fat32, 70_000),
        ] {
            for sector in [Sector::Bytes512, Sector::Bytes4096] {
                let layout = Layout {
                    hidden: 0,
                    sectors,
                    sector,
                };
                let format = Format {
                    kind: Some(kind),
                    cluster: Some(sector.bytes()),
                    label: *b"NO NAME    ",
                    serial: 0,
                    room: Room::Whole,
                };
                let shape = shaped(layout, &format).expect("a volume");
                let mut image = vec![0u8; shape.byte(u32::from(shape.reserved))];
                boot_sector(&mut image, layout, shape, &format);
                let boot: [u8; 512] = image[..512].try_into().expect("a sector");
                let geometry = Geometry::of(&boot, u64::from(sectors) * u64::from(sector.bytes()))
                    .expect("read");
                assert_eq!(geometry.kind, kind);
                assert_eq!(geometry.clusters, shape.clusters, "{kind:?} at {sector:?}");
                for cluster in [2, 3, shape.clusters + 1] {
                    assert_eq!(
                        shape.cluster_at(cluster),
                        geometry.cluster_at(cluster),
                        "{kind:?} at {sector:?}: {cluster}"
                    );
                }
            }
        }
    }

    /// Verifies: REQ-BOOT-241. Technique: boundary, exhaustive. Oracle: invariant.
    #[test]
    fn the_table_holds_every_cluster_a_reader_counts_and_no_more_than_that() {
        // Every whole MiB from the FAT32 floor to eight gigabytes, and the
        // sectors either side of each, in sectors of either size, with
        // FAT32's 32 reserved sectors and with the machine record's room: a
        // reader counts the clusters from the space the tables leave, and
        // the table has to have an entry for each.
        for sector in [Sector::Bytes512, Sector::Bytes4096] {
            let bytes = sector.bytes();
            let per_cluster = 4_096 / bytes;
            let per_mib = (1 << 20) / bytes;
            for before in [32, Room::MachineRecord.reserved() / bytes] {
                for mib in 256u32..=8192 {
                    for sectors in [mib * per_mib - 1, mib * per_mib, mib * per_mib + 7] {
                        let (table, clusters) =
                            geometry(sectors, Kind::Fat32, before, (bytes, per_cluster));
                        let free = sectors - before - 2 * table;
                        assert_eq!(clusters, free / per_cluster, "{sectors}");
                        assert!((clusters + FIRST_CLUSTER) * 4 <= table * bytes, "{sectors}");
                        // And the smallest such table: one sector less would
                        // not hold what the space beside it makes.
                        let less = table - 1;
                        let beside = (sectors - before - 2 * less) / per_cluster;
                        assert!((beside + FIRST_CLUSTER) * 4 > less * bytes, "{sectors}");
                    }
                }
            }
        }
    }

    /// Verifies: REQ-BOOT-241. Technique: boundary. Oracle: specification.
    #[test]
    fn the_kind_and_the_cluster_are_fatgen103_s_where_the_format_leaves_them_open() {
        // fatgen103's tables, at each row's last size and one sector past it.
        let mib = |count: u64| count << 20;
        assert_eq!(chosen_kind(8_400 * 512), Kind::Fat12);
        assert_eq!(chosen_kind(8_401 * 512), Kind::Fat16);
        assert_eq!(chosen_kind(mib(512)), Kind::Fat16);
        assert_eq!(chosen_kind(mib(512) + 512), Kind::Fat32);
        for (kind, bytes, cluster) in [
            (Kind::Fat16, 8_400 * 512, None),
            (Kind::Fat16, 8_401 * 512, Some(1_024)),
            (Kind::Fat16, 32_681 * 512, Some(2_048)),
            (Kind::Fat16, mib(128) + 512, Some(4_096)),
            (Kind::Fat16, mib(256) + 512, Some(8_192)),
            (Kind::Fat16, mib(512) + 512, Some(16_384)),
            (Kind::Fat16, mib(1_024) + 512, Some(32_768)),
            (Kind::Fat16, mib(2_048) + 512, None),
            (Kind::Fat32, 66_600 * 512, None),
            (Kind::Fat32, 66_601 * 512, Some(512)),
            (Kind::Fat32, 532_481 * 512, Some(4_096)),
            (Kind::Fat32, mib(8_192) + 512, Some(8_192)),
            (Kind::Fat32, mib(16_384) + 512, Some(16_384)),
            (Kind::Fat32, mib(32_768) + 512, Some(32_768)),
            (Kind::Fat12, 0, Some(512)),
        ] {
            assert_eq!(chosen_cluster(kind, bytes), cluster, "{kind:?} {bytes}");
        }
    }
}
