// SPDX-License-Identifier: Apache-2.0

//! A FAT32 filesystem, for what this project puts on one.
//!
//! Firmware reads exactly one filesystem, and this is it: an EFI System
//! Partition with `/EFI/BOOT/BOOTX64.EFI` on it, and the UKIs systemd-boot
//! finds under `/EFI/Linux/` (decision 0061). The one other volume is the
//! seed a vendor's cloud image is handed, which cloud-init finds by its
//! label (`atomos_testkit::cloud`): a volume is named by a [`Label`], the
//! ESP's or another. That is the whole requirement, and it is what makes
//! writing FAT32 a bounded piece of work rather than an adventure:
//!
//! - **Long names where a name needs one.** `EFI`, `BOOT` and `BOOTX64.EFI`
//!   are 8.3 names and are written as they are; a version's UKI,
//!   `atomos_20261209T0130Z.efi`, is not, and is written as a long name beside
//!   an alias of its directory's own (`long_names`). A name of
//!   neither kind is refused rather than shortened -- the firmware looks for
//!   an exact path, and a silently truncated one is a machine that does not
//!   boot.
//! - **Written once, whole.** Nothing edits a filesystem this project made; it is
//!   assembled in memory and handed on, like everything else here
//!   ([decision 0010](../../../docs/decisions/0010-the-tree-is-data.md)) — as
//!   the pieces that hold anything, with the files' contents borrowed. An ESP is
//!   five gibibytes and holds one file of a few hundred megabytes; the rest is
//!   zeros nobody needs to hold.
//! - **No free-space bookkeeping.** Clusters are handed out in order, once.
//!
//! - **Written clean.** A volume written here was never held, and says so
//!   where a reader looks ([`State`]): what a volume records of how it was
//!   last let go is read back from a disk by [`crate::read::esp`].
//!
//! - **In the disk's own sectors.** A FAT's sector is the disk's logical
//!   sector ([`sector::Size`]): 512 bytes, or 4096 on a disk of native
//!   4096-byte sectors, where a FAT of 512 is one no reader mounts. A
//!   cluster is four kibibytes either way -- eight sectors, or one -- so the
//!   two volumes hold the same files in the same clusters, and differ only in
//!   what they count in.
//!
//! - **Where it lies on its disk.** The boot sector says how many sectors
//!   of the disk come before it (`BPB_HiddSec`, fatgen103): the partition's
//!   first sector, as the table places it. Firmware ignores it; a reader that
//!   checks a volume against its partition, as Windows' and `fsck.fat -v`
//!   do, finds it where it is.
//!
//! What is *not* optional is the arithmetic. A boot sector whose numbers
//! disagree with each other is a filesystem some firmware mounts and others do
//! not, which is the worst class of fault this project can ship — so the numbers
//! are derived from one another here rather than written twice, and `mdir`,
//! `mtype` and `minfo` read the result in the tests (§7).

use std::borrow::Cow;
use std::collections::BTreeMap;

use atomos_init::esp::long_names;
use atomos_init::esp::shared::entry;

use crate::sector;

/// A cluster: four kibibytes, which is what every tool that makes an ESP
/// chooses and what keeps the tables small -- eight sectors of 512 bytes,
/// one of 4096.
const CLUSTER: u32 = 4096;

/// How many sectors are kept before the first FAT.
///
/// Thirty-two is the conventional number: it leaves the boot sector, the file
/// system information sector, and the backup boot sector at sector six, with
/// room after them that every tool expects to be there. Counted in sectors
/// as `mkfs.fat` counts them, of either size.
const RESERVED: u32 = 32;

/// The attribute of the root directory's entry that names the volume
/// (the specification's `ATTR_VOLUME_ID`).
const VOLUME_ID: u8 = 0x08;

/// Two copies of the allocation table, because that is what FAT32 means.
const TABLES: u32 = 2;

/// The same two numbers as the boot sector's own fields want them.
///
/// Written out rather than cast, because a cast that cannot lose anything still
/// has to be read as one that might.
const RESERVED_FIELD: u16 = 32;
const TABLES_FIELD: u8 = 2;

/// The sector of a volume, as this writer counts with it: how many bytes,
/// and how many to a cluster.
#[derive(Debug, Clone, Copy)]
struct Counted {
    /// The size of a sector, in bytes.
    bytes: u32,
    /// How many sectors a cluster takes.
    per_cluster: u32,
}

impl Counted {
    /// The sector of `size`.
    fn of(size: sector::Size) -> Self {
        let bytes = u32::try_from(size.bytes()).unwrap_or(CLUSTER);
        Self {
            bytes,
            per_cluster: CLUSTER / bytes,
        }
    }

    /// Where a sector starts, in bytes. Counted in sectors a volume fits a
    /// `u32`; in bytes, past four gibibytes, it does not.
    fn byte(self, sector: u32) -> usize {
        usize::try_from(u64::from(sector) * u64::from(self.bytes)).unwrap_or(usize::MAX)
    }
}

/// The smallest number of clusters a volume may have and still be FAT32.
///
/// Below it the specification says the volume is FAT16, and a volume that says
/// FAT32 with fewer is one some firmware refuses. It is the reason an ESP has a
/// size floor rather than being as small as its contents.
const FAT32_MINIMUM_CLUSTERS: u32 = 65_525;

/// The first cluster that holds anything. Zero and one are the two reserved
/// entries every FAT has.
const FIRST_CLUSTER: u32 = 2;

/// End of a cluster chain.
const END_OF_CHAIN: u32 = 0x0FFF_FFFF;

/// A file to put on the filesystem.
#[derive(Debug, Clone, Copy)]
pub struct File<'a> {
    /// Where it goes, in components separated by `/` —
    /// `EFI/BOOT/BOOTX64.EFI`, `EFI/Linux/atomos_20261209T0130Z.efi`.
    pub path: &'a str,
    /// What is in it.
    pub contents: &'a [u8],
}

/// A volume, as the pieces of it that hold anything. Everything between them
/// is zero.
#[derive(Debug)]
pub struct Volume<'a> {
    /// How large the volume is, in bytes.
    pub bytes: u64,
    /// What is on it, in order and not overlapping: the tables and the
    /// directories as written here, and each file's contents as the caller's
    /// own bytes.
    pub pieces: Vec<Piece<'a>>,
}

/// One stretch of a volume that holds something.
#[derive(Debug)]
pub struct Piece<'a> {
    /// Where it starts, in bytes from the start of the volume.
    pub at: u64,
    /// What is there.
    pub bytes: Cow<'a, [u8]>,
}

/// The name a volume is known by: eleven bytes, padded with spaces, as a
/// FAT boot sector holds it (`BS_VolLab`) and the root directory's first
/// entry -- where `blkid` reads it, the name a volume is found by
/// (`LABEL=`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Label([u8; 11]);

impl Label {
    /// An EFI System Partition's: every ESP this project writes.
    pub const ESP: Self = Self(*b"ATOMOS ESP ");

    /// The label `name`, padded with spaces: 1 to 11 characters, each an
    /// uppercase ASCII letter, a digit, a space, `-` or `_`, and no space
    /// first -- the characters a short name takes that every reader shows
    /// as written, uppercase as FAT keeps a label.
    ///
    /// # Errors
    ///
    /// [`Error::Label`] for any other name.
    pub fn new(name: &str) -> Result<Self, Error> {
        let bytes = name.as_bytes();
        let held = (1..=11).contains(&bytes.len())
            && bytes[0] != b' '
            && bytes.iter().all(|byte| {
                byte.is_ascii_uppercase() || byte.is_ascii_digit() || b" -_".contains(byte)
            });
        if !held {
            return Err(Error::Label {
                label: name.to_owned(),
            });
        }
        let mut label = [b' '; 11];
        label[..bytes.len()].copy_from_slice(bytes);
        Ok(Self(label))
    }

    /// The label as the boot sector holds it, its padding with it.
    #[must_use]
    pub fn bytes(&self) -> &[u8; 11] {
        &self.0
    }
}

/// Why a filesystem could not be written.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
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

    /// The volume cannot be FAT32 at all.
    #[error(
        "a volume of {sectors} sector(s) holds {clusters} cluster(s), and FAT32 needs at least \
         {FAT32_MINIMUM_CLUSTERS} -- which is why an EFI partition has a floor rather than \
         being as small as what is on it"
    )]
    BelowFat32 {
        /// How many sectors the volume has.
        sectors: u32,
        /// How many clusters that leaves.
        clusters: u32,
    },

    /// A label FAT cannot hold as written.
    #[error(
        "{label:?} is no label of a FAT volume: 1 to 11 characters, each an uppercase letter, a \
         digit, a space, `-` or `_`, and no space first"
    )]
    Label {
        /// What was given.
        label: String,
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
}

/// One directory, as it is being assembled.
#[derive(Debug, Default)]
struct Directory<'a> {
    /// Subdirectories by name, in name order so that two identical inputs
    /// produce identical bytes (§13).
    directories: BTreeMap<String, Directory<'a>>,
    /// Files by name, likewise: the caller's bytes, not a copy of them.
    files: BTreeMap<String, &'a [u8]>,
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
        contents: &'a [u8],
    ) -> Result<(), Error> {
        let twice = || Error::Twice {
            path: whole.to_owned(),
        };
        // FAT matches a name in any case: two that differ only in theirs are
        // one name.
        let other = |taken: &str| taken != name && taken.eq_ignore_ascii_case(name);
        if self
            .directories
            .keys()
            .chain(self.files.keys())
            .any(|taken| other(taken))
        {
            return Err(twice());
        }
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

    /// How many clusters this directory and everything under it needs.
    ///
    /// `root` because the root directory has no `.` and `..` — and an empty entry
    /// before a real one means *end of directory* to every reader, so the two
    /// slots cannot simply be left blank -- but its volume's label, in an
    /// entry of its own ([`lay_out`]).
    fn clusters(&self, root: bool) -> u32 {
        let entries = if root { 1 } else { 2 } + self.entries();
        let bytes = u32::try_from(entries)
            .unwrap_or(u32::MAX)
            .saturating_mul(32);
        let own = bytes.div_ceil(CLUSTER).max(1);

        let below: u32 = self
            .directories
            .values()
            .map(|directory| directory.clusters(false))
            .sum();
        let files: u32 = self
            .files
            .values()
            .map(|contents| {
                u32::try_from(contents.len())
                    .unwrap_or(u32::MAX)
                    .div_ceil(CLUSTER)
            })
            .sum();
        own + below + files
    }

    /// How many entries its names take, their long names' pieces included.
    fn entries(&self) -> usize {
        self.directories
            .keys()
            .chain(self.files.keys())
            .map(|name| long_names::entries(name))
            .sum()
    }

    /// Each of its names as the entries that carry it, directories first and
    /// then files, each in name order: the eleven characters of its own entry
    /// -- the name itself, or the alias of a long one -- and the pieces of a
    /// long name before it.
    fn spelled(&self) -> Vec<([u8; 11], Vec<[u8; 32]>)> {
        let names: Vec<&String> = self.directories.keys().chain(self.files.keys()).collect();
        let mut taken: Vec<[u8; 11]> = names
            .iter()
            .filter_map(|name| long_names::short(name))
            .collect();
        names
            .into_iter()
            .map(|name| {
                if let Some(short) = long_names::short(name) {
                    (short, Vec::new())
                } else {
                    let alias = long_names::alias(name, |candidate| taken.contains(candidate));
                    taken.push(alias);
                    (alias, long_names::pieces(name, &alias))
                }
            })
            .collect()
    }
}

/// How many sectors each table takes, and how many clusters the volume of
/// `sectors` sectors as `counted` has.
///
/// Every reader works the cluster count out from the space the tables leave --
/// the sectors past the reserved ones and both tables, in whole clusters -- so
/// that is the count, and the table is sized to it: the smallest table that
/// holds an entry for every cluster the space beside it makes. Sizing the
/// clusters first and the table after could leave a cluster's worth of space
/// unclaimed, which every reader then counted as one more cluster than the table
/// has an entry for.
fn geometry(sectors: u32, counted: Counted) -> (u32, u32) {
    let usable = sectors.saturating_sub(RESERVED);
    let beside = |table: u32| usable.saturating_sub(TABLES * table) / counted.per_cluster;
    let holds = |table: u32| {
        (u64::from(beside(table)) + u64::from(FIRST_CLUSTER)) * 4
            <= u64::from(table) * u64::from(counted.bytes)
    };
    // Never more than the smallest that holds: a table of `t` sectors holds
    // what the space beside it makes only once `t` is past `usable / 1026`
    // -- four bytes an entry for each four-kibibyte cluster, and two tables,
    // whatever the sector -- which is where the search starts; and a table
    // of every usable sector holds whatever is left beside it, which is
    // nothing.
    let table = (usable / 1026..=usable)
        .find(|&table| holds(table))
        .unwrap_or(usable);
    (table, beside(table))
}

/// Write a FAT32 filesystem of exactly `sectors` sectors, of `sector`'s
/// size -- the disk's own logical sector -- for the partition that begins
/// at the disk's sector `first`, which its boot sector says it is behind,
/// named `label`: [`Label::ESP`] for an EFI System Partition.
///
/// # Errors
///
/// [`Error::Name`] for a path FAT cannot hold, [`Error::Twice`] for one asked
/// for twice, [`Error::BelowFat32`] for a volume too small to be FAT32 at all,
/// and [`Error::Full`] for one that cannot hold the contents.
pub fn write<'a>(
    files: &[File<'a>],
    (first, sectors): (u32, u32),
    sector: sector::Size,
    label: Label,
) -> Result<Volume<'a>, Error> {
    written(
        files.iter().map(|file| (file.path, file.contents)),
        (first, sectors),
        sector,
        label,
    )
}

/// [`write`], of each path and what is in it: a path that need not live as
/// long as what the volume borrows -- a version's UKI's, made where the disk
/// is laid out.
pub(crate) fn written<'a, 'p>(
    files: impl Iterator<Item = (&'p str, &'a [u8])>,
    (first, sectors): (u32, u32),
    sector: sector::Size,
    label: Label,
) -> Result<Volume<'a>, Error> {
    let counted = Counted::of(sector);
    let mut root = Directory::default();
    for (path, contents) in files {
        let (first, rest) = components(path)?;
        root.insert(path, &first, &rest, contents)?;
    }

    let needed = root.clusters(true);

    let (table_sectors, clusters) = geometry(sectors, counted);

    if clusters < FAT32_MINIMUM_CLUSTERS {
        return Err(Error::BelowFat32 { sectors, clusters });
    }
    if clusters < needed {
        return Err(Error::Full {
            sectors,
            clusters,
            needed,
        });
    }

    let data_start = RESERVED + TABLES * table_sectors;
    // The reserved sectors and both tables: the part of the volume before the
    // first cluster, which is written here whole.
    let mut head = vec![0u8; counted.byte(data_start)];
    let mut table = vec![0u32; (clusters + FIRST_CLUSTER) as usize];
    table[0] = 0x0FFF_FFF8;
    table[1] = END_OF_CHAIN;

    // The root directory is the first cluster, and everything else follows it in
    // the order the names sort in.
    let mut next = FIRST_CLUSTER;
    let mut pieces = Vec::new();
    lay_out(
        &root,
        &mut next,
        (0, label),
        &mut table,
        &mut pieces,
        (data_start, counted),
    );

    boot_sector(&mut head, (first, sectors, counted), table_sectors, label);
    information_sector(&mut head, counted, (clusters, next));

    // Both copies, because a FAT32 volume has two and a tool that reads the
    // second one has to find the same thing.
    for copy in 0..TABLES {
        let at = counted.byte(RESERVED + copy * table_sectors);
        for (index, entry) in table.iter().enumerate() {
            let at = at + index * 4;
            head[at..at + 4].copy_from_slice(&entry.to_le_bytes());
        }
    }

    pieces.push(Piece {
        at: 0,
        bytes: Cow::Owned(head),
    });
    // A directory's entries are known only after what is below it is laid
    // out, so the pieces arrive out of order.
    pieces.sort_by_key(|piece| piece.at);
    Ok(Volume {
        bytes: u64::from(sectors) * u64::from(counted.bytes),
        pieces,
    })
}

/// Write a directory's own cluster chain and everything under it, the data
/// area starting at `data_start`, in sectors as `counted`.
///
/// `parent` is the first cluster of the directory above, or zero for the root,
/// which is what `..` points at; the root's first entry is the volume's
/// `label`, as `mkfs.fat` writes it: where `blkid` reads a FAT volume's
/// label (`LABEL=`), the boot sector's being only its `LABEL_FATBOOT`.
fn lay_out<'a>(
    directory: &Directory<'a>,
    next: &mut u32,
    (parent, label): (u32, Label),
    table: &mut [u32],
    pieces: &mut Vec<Piece<'a>>,
    (data_start, counted): (u32, Counted),
) -> u32 {
    let first = *next;
    let entries = if parent == 0 { 1 } else { 2 } + directory.entries();
    let own = u32::try_from(entries * 32)
        .unwrap_or(u32::MAX)
        .div_ceil(CLUSTER)
        .max(1);
    *next += own;
    chain(table, first, own);

    // The children first, so that their first clusters are known when the
    // entries that point at them are written.
    let mut written: Vec<[u8; 32]> = Vec::with_capacity(entries);
    if parent == 0 {
        written.push(labelled(label));
    } else {
        written.push(entry(b".          ", true, first, 0));
        // `..` of a directory in the root points at cluster zero, which is how
        // FAT spells "the root" -- not at the root's own cluster number.
        written.push(entry(b"..         ", true, parent_for_dotdot(parent), 0));
    }

    // Spelled in the order laid out: the directories, then the files.
    let mut spelled = directory.spelled().into_iter();
    for (below, (short, before)) in directory.directories.values().zip(spelled.by_ref()) {
        let at = lay_out(
            below,
            next,
            (first, label),
            table,
            pieces,
            (data_start, counted),
        );
        written.extend(before);
        written.push(entry(&short, true, at, 0));
    }
    for (contents, (short, before)) in directory.files.values().zip(spelled) {
        let clusters = u32::try_from(contents.len())
            .unwrap_or(u32::MAX)
            .div_ceil(CLUSTER);
        // An empty file has no cluster at all, and says so with cluster zero:
        // the specification's rule, and what a checker truncates a chain to
        // when it finds one on a file of no bytes.
        let at = if clusters == 0 { 0 } else { *next };
        if clusters != 0 {
            *next += clusters;
            chain(table, at, clusters);
            pieces.push(Piece {
                at: cluster_at(data_start, at, counted),
                bytes: Cow::Borrowed(*contents),
            });
        }
        written.extend(before);
        written.push(entry(
            &short,
            false,
            at,
            u32::try_from(contents.len()).unwrap_or(u32::MAX),
        ));
    }

    pieces.push(Piece {
        at: cluster_at(data_start, first, counted),
        bytes: Cow::Owned(written.concat()),
    });
    first
}

/// The root directory's entry of the volume's label: the label as its
/// name, the attribute `ATTR_VOLUME_ID` alone, no cluster and no size --
/// the times as every other entry's.
fn labelled(label: Label) -> [u8; 32] {
    let mut labelled = entry(label.bytes(), false, 0, 0);
    labelled[11] = VOLUME_ID;
    labelled
}

/// Where a cluster starts, in bytes from the start of the volume whose data
/// area starts at sector `data_start`, its sectors as `counted`.
fn cluster_at(data_start: u32, cluster: u32, counted: Counted) -> u64 {
    (u64::from(data_start) + u64::from(cluster - FIRST_CLUSTER) * u64::from(counted.per_cluster))
        * u64::from(counted.bytes)
}

/// What `..` points at: zero when the parent is the root.
///
/// FAT spells the root as cluster zero in a `..` entry, whatever cluster the root
/// actually occupies. A reader that followed the real number would find the root
/// and then disagree with every other implementation.
fn parent_for_dotdot(parent: u32) -> u32 {
    if parent == FIRST_CLUSTER { 0 } else { parent }
}

/// Mark a run of clusters as one chain.
fn chain(table: &mut [u32], first: u32, count: u32) {
    for step in 0..count {
        let at = (first + step) as usize;
        table[at] = if step + 1 == count {
            END_OF_CHAIN
        } else {
            first + step + 1
        };
    }
}

/// The boot sector, and the backup copy every tool looks for at sector six:
/// a sector of `counted`'s size, its fields in the first 512 bytes and the
/// signature at byte 510 whatever the size, as the specification places it.
/// `first` is the disk's sector the partition begins at.
fn boot_sector(
    image: &mut [u8],
    (first, sectors, counted): (u32, u32, Counted),
    table_sectors: u32,
    label: Label,
) {
    let mut boot = vec![0u8; counted.byte(1)];
    // A jump instruction and an OEM name: firmware does not run this, and a
    // filesystem without them is one some tools refuse to look at.
    boot[..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
    boot[3..11].copy_from_slice(b"atomos  ");
    let bytes = u16::try_from(counted.bytes).unwrap_or(u16::MAX);
    boot[11..13].copy_from_slice(&bytes.to_le_bytes());
    boot[13] = u8::try_from(counted.per_cluster).unwrap_or(u8::MAX);
    boot[14..16].copy_from_slice(&RESERVED_FIELD.to_le_bytes());
    boot[16] = TABLES_FIELD;
    // FAT32 keeps the root directory in the data area, so the two FAT16 fields
    // are zero and the count of sectors is the 32-bit one.
    boot[17..19].copy_from_slice(&0u16.to_le_bytes());
    boot[19..21].copy_from_slice(&0u16.to_le_bytes());
    boot[21] = 0xF8;
    boot[22..24].copy_from_slice(&0u16.to_le_bytes());
    boot[24..26].copy_from_slice(&32u16.to_le_bytes());
    boot[26..28].copy_from_slice(&2u16.to_le_bytes());
    // BPB_HiddSec: the sectors of the disk before the partition.
    boot[28..32].copy_from_slice(&first.to_le_bytes());
    boot[32..36].copy_from_slice(&sectors.to_le_bytes());
    boot[36..40].copy_from_slice(&table_sectors.to_le_bytes());
    boot[44..48].copy_from_slice(&FIRST_CLUSTER.to_le_bytes());
    boot[48..50].copy_from_slice(&1u16.to_le_bytes());
    boot[50..52].copy_from_slice(&6u16.to_le_bytes());
    boot[64] = 0x80;
    boot[66] = 0x29;
    boot[67..71].copy_from_slice(&0x4154_4F4Du32.to_le_bytes());
    boot[71..82].copy_from_slice(&label.0);
    boot[82..90].copy_from_slice(b"FAT32   ");
    boot[510] = 0x55;
    boot[511] = 0xAA;

    image[..boot.len()].copy_from_slice(&boot);
    let backup = counted.byte(6);
    image[backup..backup + boot.len()].copy_from_slice(&boot);
}

/// The file system information sector, which says what is free: the second
/// of the volume, of `counted`'s size, its fields in the first 512 bytes of
/// it as the specification places them whatever the size.
fn information_sector(image: &mut [u8], counted: Counted, (clusters, used): (u32, u32)) {
    let mut sector = vec![0u8; counted.byte(1)];
    sector[..4].copy_from_slice(&0x4161_5252u32.to_le_bytes());
    sector[484..488].copy_from_slice(&0x6141_7272u32.to_le_bytes());
    // What is free, and where to start looking. `used` is the next cluster
    // nothing has been put in, so what is free is everything from there on.
    sector[488..492].copy_from_slice(&(clusters + FIRST_CLUSTER - used).to_le_bytes());
    sector[492..496].copy_from_slice(&used.to_le_bytes());
    sector[508..512].copy_from_slice(&0xAA55_0000u32.to_le_bytes());

    let at = counted.byte(1);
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
        if long_names::short(part).is_none() && !long_names::usable(part) {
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

/// Where a FAT32 boot sector keeps the state byte: `BS_Reserved1`, at 0x41
/// (fatgen103, "FAT32 Structure Starting at Offset 36").
const STATE_BYTE: usize = 0x41;

/// The state byte's bit a read-write mount sets and a clean unmount clears.
const HELD_FOR_WRITING: u8 = 0x01;

/// `FAT[1]`'s bit that is set while the volume is shut down cleanly:
/// fatgen103's `ClnShutBitMask` for FAT32, bit 27.
const CLEAN_SHUTDOWN: u32 = 0x0800_0000;

/// `FAT[1]`'s bit that is set while no disk error was met: fatgen103's
/// `HrdErrBitMask` for FAT32, bit 26.
const NO_DISK_ERROR: u32 = 0x0400_0000;

/// What a FAT32 volume records of how it was last let go, in the two places
/// Microsoft's FAT specification (fatgen103) gives it: the boot sector's
/// `BS_Reserved1` byte, which Linux's driver keeps as the volume's state,
/// and the clean-shutdown and disk-error bits of the second entry of its
/// table, `FAT[1]`. Read by [`crate::read::esp`]; a volume this writes is
/// [`State::CLEAN`].
///
/// Linux's driver sets the state byte's lowest bit when it mounts a volume
/// read-write and clears it when it lets the volume go; a volume it finds
/// with the bit set it warns about at that mount ("Volume was not properly
/// unmounted") and leaves set from then on, for a checker to clear. The
/// specification has a driver clear `FAT[1]`'s clean-shutdown bit while it
/// holds the volume and set it again when it lets it go. Both say the same
/// of the volume: something held it for writing and was cut off before it
/// let go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct State {
    /// The boot sector's state byte says a read-write mount still holds the
    /// volume: one that was never unmounted, or one Linux found so.
    pub held_for_writing: bool,
    /// `FAT[1]` says the volume was not shut down cleanly.
    pub shut_down_uncleanly: bool,
    /// `FAT[1]` says a disk error was met on it.
    pub disk_error: bool,
}

impl State {
    /// A volume let go cleanly, with no disk error met: as a writer of a
    /// whole volume leaves it, and every clean unmount.
    pub const CLEAN: Self = Self {
        held_for_writing: false,
        shut_down_uncleanly: false,
        disk_error: false,
    };

    /// The state of the volume whose boot sector's first 512 bytes are
    /// `boot` and whose table's second entry is `second_entry`.
    #[must_use]
    pub fn of(boot: &[u8; 512], second_entry: u32) -> Self {
        Self {
            held_for_writing: boot[STATE_BYTE] & HELD_FOR_WRITING != 0,
            shut_down_uncleanly: second_entry & CLEAN_SHUTDOWN == 0,
            disk_error: second_entry & NO_DISK_ERROR == 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{CLUSTER, Counted, FIRST_CLUSTER, RESERVED, State, TABLES, geometry};
    use crate::sector;

    #[test]
    fn the_esp_holds_two_boot_images_of_five_hundred_mebibytes_and_its_directories() {
        // Q-403: one gibibyte, for the UKIs of both slots -- a kernel, a small
        // initramfs and a command line, about a hundred megabytes each -- and
        // the ESP's atomos files; five hundred mebibytes each is room five
        // times over, beside the root, EFI, BOOT and atomos, a cluster each.
        // The same on a disk of either sector size.
        for size in sector::Size::ALL {
            let counted = Counted::of(size);
            let sectors = u32::try_from(crate::disk::ESP / size.bytes()).expect("a u32");
            let (_, clusters) = geometry(sectors, counted);
            let image = (500u64 << 20).div_ceil(u64::from(CLUSTER));
            let needed = 2 * image + 4;
            assert!(
                u64::from(clusters) >= needed,
                "{size}: {clusters} clusters, and two images take {needed}"
            );
        }
    }

    #[test]
    fn a_sector_past_four_gibibytes_is_where_it_is() {
        // Counted in sectors a volume fits a u32; in bytes it does not, and a
        // multiplication in u32 wrapped round to the start of the volume.
        let small = Counted::of(sector::Size::Bytes512);
        assert_eq!(small.byte(8_388_608), 4 * 1024 * 1024 * 1024);
        assert_eq!(small.byte(1), 512);
        let large = Counted::of(sector::Size::Bytes4096);
        assert_eq!(large.byte(1_048_576), 4 * 1024 * 1024 * 1024);
        assert_eq!(large.byte(1), 4096);
        assert_eq!((small.per_cluster, large.per_cluster), (8, 1));
    }

    #[test]
    fn the_table_holds_every_cluster_a_reader_counts_and_no_more_than_that() {
        // Every whole MiB from the FAT32 floor to eight gigabytes, and the
        // sectors either side of each, in sectors of either size: a reader
        // counts the clusters from the space the tables leave, and the table
        // has to have an entry for each.
        for size in sector::Size::ALL {
            let counted = Counted::of(size);
            let per_mib = u32::try_from((1 << 20) / size.bytes()).expect("small");
            for mib in 256u32..=8192 {
                for sectors in [mib * per_mib - 1, mib * per_mib, mib * per_mib + 7] {
                    let (table, clusters) = geometry(sectors, counted);
                    let free = sectors - RESERVED - TABLES * table;
                    assert_eq!(clusters, free / counted.per_cluster, "{size}: {sectors}");
                    assert!(
                        (clusters + FIRST_CLUSTER) * 4 <= table * counted.bytes,
                        "{size}: {sectors} sectors: {clusters} clusters in a {table}-sector table"
                    );
                    // And the smallest such table: one sector less would not
                    // hold what the space beside it makes.
                    let less = table - 1;
                    let beside = (sectors - RESERVED - TABLES * less) / counted.per_cluster;
                    assert!(
                        (beside + FIRST_CLUSTER) * 4 > less * counted.bytes,
                        "{size}: {sectors} sectors"
                    );
                }
            }
        }
    }

    /// A FAT32 boot sector as fatgen103 lays one out, its state byte
    /// `state`: the fields this reads, and the signature.
    fn boot(state: u8) -> [u8; 512] {
        let mut boot = [0u8; 512];
        boot[0x40] = 0x80;
        boot[0x41] = state;
        boot[0x42] = 0x29;
        boot[510] = 0x55;
        boot[511] = 0xAA;
        boot
    }

    #[test]
    fn a_volume_let_go_cleanly_reads_clean() {
        // fatgen103: FAT[1] of a FAT32 volume is 0x0FFFFFFF as a format
        // writes it, both high bits set; BS_Reserved1 nought.
        assert_eq!(State::of(&boot(0x00), 0x0FFF_FFFF), State::CLEAN);
        // The reserved top four bits are no part of it.
        assert_eq!(State::of(&boot(0x00), 0xFFFF_FFFF), State::CLEAN);
    }

    #[test]
    fn each_mark_of_a_volume_not_let_go_is_read_where_the_specification_puts_it() {
        // The lowest bit of the state byte, the one Linux's driver sets;
        // the byte's other bits are no part of it.
        let held = State::of(&boot(0x01), 0x0FFF_FFFF);
        assert_eq!(
            held,
            State {
                held_for_writing: true,
                ..State::CLEAN
            }
        );
        assert_eq!(State::of(&boot(0x02), 0x0FFF_FFFF), State::CLEAN);
        // ClnShutBitMask, bit 27, cleared.
        assert_eq!(
            State::of(&boot(0x00), 0x07FF_FFFF),
            State {
                shut_down_uncleanly: true,
                ..State::CLEAN
            }
        );
        // HrdErrBitMask, bit 26, cleared.
        assert_eq!(
            State::of(&boot(0x00), 0x0BFF_FFFF),
            State {
                disk_error: true,
                ..State::CLEAN
            }
        );
        let every = State::of(&boot(0x01), 0x03FF_FFFF);
        assert_eq!(
            every,
            State {
                held_for_writing: true,
                shut_down_uncleanly: true,
                disk_error: true,
            }
        );
    }
}
