// SPDX-License-Identifier: Apache-2.0

//! What a volume's boot sector says, worked out once for the reader, the
//! editor and the check: where its tables, its root directory and its
//! clusters lie, how many clusters it has, and so which FAT it is
//! (Microsoft's FAT specification, fatgen103, "FAT Data Structure" and
//! "FAT Type Determination"); and the allocation table's entries as each
//! kind packs them.
//!
//! The kind is the count of clusters, as fatgen103 says it is: below 4,085
//! FAT12, below 65,525 FAT16, and FAT32 from there -- but for a boot sector
//! laid out as FAT32's, no root region and its table's size in the 32-bit
//! field, which is read as FAT32 whatever its count, as the editor this
//! crate's came from read the ESP and `repair_esp`'s corpus holds such
//! volumes of a mebibyte; [`Geometry::counted`] keeps the kind the count
//! says, which the check finds apart. A FAT12 or FAT16 layout of FAT32's
//! count is [`Unusable::Kind`], its table's entries naming too few, and a
//! FAT32 layout with a root region or another without one
//! [`Unusable::Root`], since no reader can agree with itself on where such a
//! volume's root is.

/// The kinds of FAT, by the width of an allocation table's entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// Twelve bits an entry, below 4,085 clusters.
    Fat12,
    /// Sixteen bits, below 65,525.
    Fat16,
    /// Twenty-eight of thirty-two bits, the top four reserved.
    Fat32,
}

/// The fewest clusters a FAT16 volume has: fatgen103's 4,085.
pub const FAT16_FEWEST: u32 = 4_085;

/// The fewest clusters a FAT32 volume has: fatgen103's 65,525.
pub const FAT32_FEWEST: u32 = 65_525;

/// The first cluster that holds anything: entries nought and one are the
/// table's own.
pub const FIRST_CLUSTER: u32 = 2;

/// The largest allocation table this reads into memory, in bytes: a FAT32
/// volume of two tebibytes at clusters of 32 KiB has one of 256 MiB, and
/// FAT12 and FAT16 have none larger than 128 KiB.
pub const LARGEST_TABLE: u64 = 256 << 20;

/// What an allocation table's entry says of its cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Link {
    /// The cluster is free.
    Free,
    /// The chain goes on at this cluster.
    Next(u32),
    /// The cluster is marked bad.
    Bad,
    /// The chain ends here.
    End,
    /// A value no table holds for a cluster of the volume: one, or a
    /// cluster number the kind reserves.
    Reserved(u32),
}

impl Kind {
    /// The kind of a volume of `clusters` clusters (fatgen103).
    #[must_use]
    pub fn of(clusters: u32) -> Self {
        if clusters < FAT16_FEWEST {
            Self::Fat12
        } else if clusters < FAT32_FEWEST {
            Self::Fat16
        } else {
            Self::Fat32
        }
    }

    /// Its name, as its boot sector's type field and every tool write it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Fat12 => "FAT12",
            Self::Fat16 => "FAT16",
            Self::Fat32 => "FAT32",
        }
    }

    /// The bits of an entry that are its value: FAT32's top four are
    /// reserved and kept as they are.
    #[must_use]
    pub fn mask(self) -> u32 {
        match self {
            Self::Fat12 => 0x0FFF,
            Self::Fat16 => 0xFFFF,
            Self::Fat32 => 0x0FFF_FFFF,
        }
    }

    /// The value a writer ends a chain with.
    #[must_use]
    pub fn end(self) -> u32 {
        self.mask()
    }

    /// The value that marks a cluster bad.
    #[must_use]
    pub fn bad(self) -> u32 {
        self.mask() - 8
    }

    /// The highest cluster number of the kind: the bad mark's less one.
    #[must_use]
    pub fn last_cluster(self) -> u32 {
        self.bad() - 1
    }

    /// The fewest clusters a volume of the kind has.
    #[must_use]
    pub fn fewest_clusters(self) -> u32 {
        match self {
            Self::Fat12 => 1,
            Self::Fat16 => FAT16_FEWEST,
            Self::Fat32 => FAT32_FEWEST,
        }
    }

    /// The most clusters a volume of the kind has.
    #[must_use]
    pub fn most_clusters(self) -> u32 {
        match self {
            Self::Fat12 => FAT16_FEWEST - 1,
            Self::Fat16 => FAT32_FEWEST - 1,
            // The highest cluster number, less the two the table keeps.
            Self::Fat32 => self.last_cluster() - 1,
        }
    }

    /// What an entry's `value` says of its cluster on a volume of
    /// `clusters` clusters.
    #[must_use]
    pub fn link(self, value: u32, clusters: u32) -> Link {
        let value = value & self.mask();
        if value == 0 {
            Link::Free
        } else if value == self.bad() {
            Link::Bad
        } else if value > self.bad() {
            Link::End
        } else if value >= FIRST_CLUSTER && value - FIRST_CLUSTER < clusters {
            Link::Next(value)
        } else {
            Link::Reserved(value)
        }
    }

    /// How many bytes the entries of `entries` clusters, the table's two
    /// included, take.
    #[must_use]
    pub fn table_bytes(self, entries: u64) -> u64 {
        match self {
            Self::Fat12 => (entries * 3).div_ceil(2),
            Self::Fat16 => entries * 2,
            Self::Fat32 => entries * 4,
        }
    }

    /// Where the entry of cluster `cluster` begins in a table, in bytes, and
    /// how many bytes hold it.
    #[must_use]
    pub fn entry_at(self, cluster: u32) -> (u64, usize) {
        let cluster = u64::from(cluster);
        match self {
            Self::Fat12 => (cluster + cluster / 2, 2),
            Self::Fat16 => (cluster * 2, 2),
            Self::Fat32 => (cluster * 4, 4),
        }
    }

    /// The entry of cluster `cluster`, from the bytes [`Self::entry_at`]
    /// names for it: a FAT12 entry is the low twelve bits of an even
    /// cluster's two bytes and the high twelve of an odd one's.
    #[must_use]
    pub fn entry(self, cluster: u32, bytes: &[u8]) -> u32 {
        let word = |at: usize| bytes.get(at).copied().map_or(0, u32::from);
        match self {
            Self::Fat12 => {
                let pair = word(0) | (word(1) << 8);
                if cluster.is_multiple_of(2) {
                    pair & 0x0FFF
                } else {
                    pair >> 4
                }
            }
            Self::Fat16 => word(0) | (word(1) << 8),
            Self::Fat32 => word(0) | (word(1) << 8) | (word(2) << 16) | (word(3) << 24),
        }
    }

    /// Every entry of a table whose bytes are `table`, for `entries`
    /// clusters, the table's two included.
    #[must_use]
    pub fn entries(self, table: &[u8], entries: u32) -> Vec<u32> {
        (0..entries)
            .map(|cluster| {
                let (at, length) = self.entry_at(cluster);
                let at = usize::try_from(at).unwrap_or(usize::MAX);
                let bytes = table.get(at..at.saturating_add(length)).unwrap_or(&[]);
                self.entry(cluster, bytes)
            })
            .collect()
    }

    /// `table`, the table's bytes, with the entry of `cluster` set to
    /// `value`, a FAT12 entry's neighbour's half byte and a FAT32 entry's
    /// top four bits kept.
    pub fn set(self, table: &mut [u8], cluster: u32, value: u32) {
        let (at, _) = self.entry_at(cluster);
        let at = usize::try_from(at).unwrap_or(usize::MAX);
        let value = value & self.mask();
        match self {
            Self::Fat12 => {
                let [low, high, ..] = (if cluster.is_multiple_of(2) {
                    let kept = u32::from(table[at + 1] & 0xF0) << 8;
                    kept | value
                } else {
                    let kept = u32::from(table[at] & 0x0F);
                    kept | (value << 4)
                })
                .to_le_bytes();
                table[at] = low;
                table[at + 1] = high;
            }
            Self::Fat16 => {
                table[at..at + 2].copy_from_slice(&value.to_le_bytes()[..2]);
            }
            Self::Fat32 => {
                let kept =
                    u32::from_le_bytes([table[at], table[at + 1], table[at + 2], table[at + 3]])
                        & !self.mask();
                table[at..at + 4].copy_from_slice(&(kept | value).to_le_bytes());
            }
        }
    }
}

/// The sizes of a sector FAT has, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Sector {
    /// 512 bytes, which every firmware reads.
    Bytes512,
    /// 1,024.
    Bytes1024,
    /// 2,048.
    Bytes2048,
    /// 4,096: a disk of native 4096-byte sectors, where a FAT of 512 is one
    /// no reader mounts.
    Bytes4096,
}

impl Sector {
    /// Every size, smallest first.
    pub const ALL: [Self; 4] = [
        Self::Bytes512,
        Self::Bytes1024,
        Self::Bytes2048,
        Self::Bytes4096,
    ];

    /// Its bytes.
    #[must_use]
    pub fn bytes(self) -> u32 {
        match self {
            Self::Bytes512 => 512,
            Self::Bytes1024 => 1_024,
            Self::Bytes2048 => 2_048,
            Self::Bytes4096 => 4_096,
        }
    }

    /// The size of `bytes`, where FAT has one.
    #[must_use]
    pub fn of(bytes: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|size| size.bytes() == bytes)
    }
}

/// Where a directory's entries are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Directory {
    /// A FAT12 or FAT16 root: a region of its own between the tables and
    /// the clusters, of a fixed number of entries.
    Region {
        /// Where it starts, in bytes from the volume's start.
        at: u64,
        /// How many entries it holds.
        entries: u32,
    },
    /// A chain of clusters, from this one: every directory's but a FAT12 or
    /// FAT16 root.
    Chain(u32),
}

/// A volume's numbers, as its boot sector says them and its size bounds
/// them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Geometry {
    /// Its kind: FAT32 where its boot sector is laid out as FAT32's, and
    /// otherwise by its count of clusters.
    pub kind: Kind,
    /// The kind its count of clusters alone makes it (fatgen103): its kind,
    /// but for a FAT32 layout of fewer than 65,525 clusters.
    pub counted: Kind,
    /// Its sector, in bytes.
    pub sector: u32,
    /// Its cluster, in bytes.
    pub cluster: u32,
    /// How many sectors it has, as its boot sector says.
    pub sectors: u32,
    /// The sectors of its disk before it (`BPB_HiddSec`).
    pub hidden: u32,
    /// How many sectors come before the first table.
    pub reserved: u32,
    /// How many tables it keeps, one after the other.
    pub tables: u32,
    /// How many sectors each table takes.
    pub table_sectors: u32,
    /// FAT32's one table in use, counted from nought, where its boot
    /// sector turns the mirroring of the tables off (`BPB_ExtFlags` bit 7):
    /// fatgen103 has only that table valid then. None where every copy is
    /// kept alike.
    pub active: Option<u32>,
    /// Where the first table is, in bytes from the volume's start.
    pub table_at: u64,
    /// Where its root directory is.
    pub root: Directory,
    /// Where cluster 2 is, in bytes from the volume's start.
    pub data_at: u64,
    /// How many clusters its boot sector counts.
    pub clusters: u32,
    /// How many of them lie within the bytes it was opened in: as many,
    /// unless its boot sector says it is larger than its partition.
    pub within: u32,
    /// Where FAT32's file system information sector is, in bytes, where
    /// its boot sector names one among the reserved sectors.
    pub information: Option<u64>,
    /// Where FAT32's copy of the boot sector is, in bytes, likewise.
    pub backup: Option<u64>,
}

atomos_error::error! {
    /// Why a boot sector describes no volume this reads.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Unusable {
        /// No `55 AA` at bytes 510 and 511.
        #[error("its boot sector has no signature")]
        Unsigned,
        /// A sector of a size FAT does not have.
        #[error("its boot sector says sectors of {0} bytes, and FAT has 512, 1024, 2048 or 4096")]
        SectorSize(u16),
        /// A cluster that is no power of two sectors, or none.
        #[error("its boot sector says clusters of {0} sectors, and FAT has a power of two up to 128")]
        ClusterSectors(u8),
        /// No reserved sector, where the boot sector itself is one.
        #[error("its boot sector says no reserved sector, where it is one itself")]
        Unreserved,
        /// No allocation table.
        #[error("its boot sector says no allocation table")]
        Untabled,
        /// A count of sectors of nought, or one that leaves no cluster.
        #[error("its boot sector says {sectors} sectors, and its tables and root leave no cluster")]
        Clusterless {
            /// The sectors it says.
            sectors: u32,
        },
        /// A table larger than [`LARGEST_TABLE`].
        #[error("its boot sector says tables of {0} bytes, more than any FAT volume needs")]
        TableLarge(u64),
        /// A table smaller than its clusters need.
        #[error("its tables of {held} bytes hold no entry for every one of its {clusters} clusters")]
        TableShort {
            /// The bytes a table has.
            held: u64,
            /// The clusters it has to have an entry for.
            clusters: u32,
        },
        /// Laid out as FAT12's or FAT16's and counting FAT32's clusters, more
        /// than a table of 16-bit entries names.
        #[error(
            "its boot sector is laid out as FAT12's or FAT16's and counts the {0} clusters of FAT32"
        )]
        Kind(u32),
        /// A root region in a FAT32 layout, or none in a FAT12 or FAT16 one.
        #[error(
            "its boot sector is laid out as {} and says a root region of {entries} entries",
            if *laid_out_as_fat32 { "FAT32's" } else { "FAT12's or FAT16's" }
        )]
        Root {
            /// Whether its fields are FAT32's: a table's size in the 32-bit
            /// field.
            laid_out_as_fat32: bool,
            /// The root region's entries it says.
            entries: u32,
        },
        /// FAT32's root directory at a cluster the volume does not have.
        #[error("its root directory is at cluster {0}, which the volume does not have")]
        RootOutside(u32),
        /// FAT32's mirroring turned off for a table the volume does not have.
        #[error("its boot sector says table {active} alone is in use, of its {tables}")]
        ActiveTable {
            /// The table it says is in use, counted from nought.
            active: u32,
            /// How many tables it has.
            tables: u32,
        },
    }
}

impl Geometry {
    /// The volume whose boot sector's first 512 bytes are `boot`, in the
    /// `bytes` it was opened in -- its partition, or its file.
    ///
    /// # Errors
    ///
    /// [`Unusable`]: a boot sector whose numbers are none FAT has.
    pub fn of(boot: &[u8; 512], bytes: u64) -> Result<Self, Unusable> {
        let le16 = |at: usize| u16::from_le_bytes([boot[at], boot[at + 1]]);
        let le32 =
            |at: usize| u32::from_le_bytes([boot[at], boot[at + 1], boot[at + 2], boot[at + 3]]);
        if boot[510..] != [0x55, 0xAA] {
            return Err(Unusable::Unsigned);
        }
        let sector = Sector::of(u32::from(le16(11)))
            .ok_or(Unusable::SectorSize(le16(11)))?
            .bytes();
        let per_cluster = boot[13];
        if !per_cluster.is_power_of_two() {
            return Err(Unusable::ClusterSectors(per_cluster));
        }
        let reserved = u32::from(le16(14));
        if reserved == 0 {
            return Err(Unusable::Unreserved);
        }
        let tables = u32::from(boot[16]);
        if tables == 0 {
            return Err(Unusable::Untabled);
        }
        let root_entries = u32::from(le16(17));
        let sectors = match le16(19) {
            0 => le32(32),
            small => u32::from(small),
        };
        let laid_out_as_fat32 = le16(22) == 0;
        let table_sectors = if laid_out_as_fat32 {
            le32(36)
        } else {
            u32::from(le16(22))
        };
        let table_bytes = u64::from(table_sectors) * u64::from(sector);
        if table_bytes > LARGEST_TABLE {
            return Err(Unusable::TableLarge(table_bytes));
        }
        let root_sectors = (root_entries * 32).div_ceil(sector);
        // Each below 2^32 sectors, so their sum within a u64.
        let before_data = u64::from(reserved)
            + u64::from(tables) * u64::from(table_sectors)
            + u64::from(root_sectors);
        let clusters = u64::from(sectors)
            .checked_sub(before_data)
            .map(|data| data / u64::from(per_cluster))
            .and_then(|clusters| u32::try_from(clusters).ok())
            .filter(|clusters| *clusters > 0)
            .ok_or(Unusable::Clusterless { sectors })?;
        let (kind, counted) = kinds(laid_out_as_fat32, root_entries, clusters)?;
        // BPB_ExtFlags, FAT32's alone: bit 7 turns mirroring off, and bits 0
        // to 3 then name the table in use.
        let flags = if laid_out_as_fat32 { le16(40) } else { 0 };
        let active = (flags & 0x80 != 0).then_some(u32::from(flags & 0x0F));
        if let Some(active) = active.filter(|active| *active >= tables) {
            return Err(Unusable::ActiveTable { active, tables });
        }
        let held = table_bytes;
        if kind.table_bytes(u64::from(clusters) + 2) > held {
            return Err(Unusable::TableShort { held, clusters });
        }
        let sector64 = u64::from(sector);
        let cluster = u32::from(per_cluster) * sector;
        let table_at = u64::from(reserved) * sector64;
        let root_at = table_at + u64::from(tables) * table_bytes;
        let data_at = before_data * sector64;
        let root = if kind == Kind::Fat32 {
            let first = le32(44);
            if !(FIRST_CLUSTER..clusters + FIRST_CLUSTER).contains(&first) {
                return Err(Unusable::RootOutside(first));
            }
            Directory::Chain(first)
        } else {
            Directory::Region {
                at: root_at,
                entries: root_entries,
            }
        };
        let within = bytes.saturating_sub(data_at) / u64::from(cluster);
        let among_reserved = |at: u16| {
            let at = u32::from(at);
            (kind == Kind::Fat32 && (1..reserved).contains(&at)).then(|| u64::from(at) * sector64)
        };
        Ok(Self {
            kind,
            counted,
            sector,
            cluster,
            sectors,
            hidden: le32(28),
            reserved,
            tables,
            table_sectors,
            active,
            table_at,
            root,
            data_at,
            clusters,
            within: u32::try_from(within).unwrap_or(u32::MAX).min(clusters),
            information: among_reserved(le16(48)),
            backup: among_reserved(le16(50)),
        })
    }

    /// Where cluster `cluster` starts, in bytes from the volume's start.
    #[must_use]
    pub fn cluster_at(&self, cluster: u32) -> u64 {
        cluster_at(self.data_at, self.cluster, cluster)
    }

    /// How many bytes each table takes.
    #[must_use]
    pub fn table_bytes(&self) -> u64 {
        u64::from(self.table_sectors) * u64::from(self.sector)
    }

    /// Where the table in use is, in bytes from the volume's start: the one
    /// [`Self::active`] names, and otherwise the first.
    #[must_use]
    pub fn table_in_use(&self) -> u64 {
        self.table_at + u64::from(self.active.unwrap_or(0)) * self.table_bytes()
    }

    /// The tables a writer keeps, counted from nought: every one, or the one
    /// in use alone where mirroring is off.
    #[must_use]
    pub fn kept_tables(&self) -> std::ops::Range<u32> {
        match self.active {
            Some(active) => active..active + 1,
            None => 0..self.tables,
        }
    }

    /// How many bytes of a table its clusters' entries take, the table's
    /// two included.
    #[must_use]
    pub fn entries_bytes(&self) -> u64 {
        self.kind.table_bytes(u64::from(self.clusters) + 2)
    }

    /// Where the state byte is: `BS_Reserved1`, at 0x25 of a FAT12 or FAT16
    /// boot sector and at 0x41 of a FAT32 one.
    #[must_use]
    pub fn state_byte(&self) -> usize {
        if self.kind == Kind::Fat32 { 0x41 } else { 0x25 }
    }
}

/// Where cluster `cluster` starts, in bytes from the volume's start, on a
/// volume whose cluster 2 starts at `data_at` and whose clusters are
/// `size` bytes: the one mapping of a cluster to its bytes, the writer's,
/// the reader's, the editor's and the check's.
#[must_use]
pub fn cluster_at(data_at: u64, size: u32, cluster: u32) -> u64 {
    data_at + u64::from(cluster.saturating_sub(FIRST_CLUSTER)) * u64::from(size)
}

/// A volume's kind and the kind its count of clusters alone makes it, of a
/// boot sector laid out as FAT32's or not, with a root region of
/// `root_entries` and `clusters` clusters: the module's rule.
fn kinds(
    laid_out_as_fat32: bool,
    root_entries: u32,
    clusters: u32,
) -> Result<(Kind, Kind), Unusable> {
    let counted = Kind::of(clusters);
    if !laid_out_as_fat32 && counted == Kind::Fat32 {
        return Err(Unusable::Kind(clusters));
    }
    if laid_out_as_fat32 == (root_entries != 0) {
        return Err(Unusable::Root {
            laid_out_as_fat32,
            entries: root_entries,
        });
    }
    let kind = if laid_out_as_fat32 {
        Kind::Fat32
    } else {
        counted
    };
    Ok((kind, counted))
}

/// A chain of clusters as a table links it, walked by [`walk`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Walked {
    /// Its clusters, in order, as many as the walk took.
    pub clusters: Vec<u32>,
    /// Whether the chain goes on past them.
    pub further: bool,
}

atomos_error::error! {
    /// Why a chain could not be walked.
    #[derive(Debug)]
    pub enum Broken {
        /// Through a cluster the volume does not have.
        #[error("a chain runs through cluster {0}, past the volume")]
        Outside(u32),
        /// Back to a cluster it came through.
        #[error("a chain comes back to cluster {0}")]
        Looped(u32),
        /// The table could not be read.
        #[error("the allocation table could not be read")]
        Unread(#[source] std::io::Error),
    }
}

/// The chain of a volume of `kind` and `clusters` clusters from `first`, its
/// entries as `next` reads them, walked for at most `most` clusters: the one
/// walk of a chain, the reader's and the editor's.
///
/// A chain goes on through every cluster number the kind has, and ends at
/// anything else -- the end mark, the bad mark, a free entry, one: what a
/// reader that only follows a chain takes as its end, and the check
/// ([`crate::check`]) names. Nought, an empty file's first cluster, is a
/// chain of none.
///
/// # Errors
///
/// [`Broken`]: a cluster past the volume's, one reached twice, or a table
/// that could not be read.
pub fn walk(
    (kind, clusters): (Kind, u32),
    first: u32,
    most: usize,
    mut next: impl FnMut(u32) -> Result<u32, std::io::Error>,
) -> Result<Walked, Broken> {
    let mut walked = Vec::new();
    let mut seen = Passed::Few(std::collections::BTreeSet::new());
    let mut cluster = first;
    while (FIRST_CLUSTER..=kind.last_cluster()).contains(&cluster) {
        if walked.len() == most {
            return Ok(Walked {
                clusters: walked,
                further: true,
            });
        }
        if cluster - FIRST_CLUSTER >= clusters {
            return Err(Broken::Outside(cluster));
        }
        if !seen.first(cluster, clusters) {
            return Err(Broken::Looped(cluster));
        }
        walked.push(cluster);
        cluster = next(cluster).map_err(Broken::Unread)? & kind.mask();
    }
    Ok(Walked {
        clusters: walked,
        further: false,
    })
}

/// How many clusters a walk keeps in a set before a bit for every cluster
/// of the volume costs less.
const FEW: usize = 4_096;

/// The clusters a walk has passed: a set while they are few, and past
/// [`FEW`] a bit for every cluster of the volume -- an eighth of a byte a
/// cluster, however long a hostile chain runs, beside the list of them the
/// walk answers with.
enum Passed {
    Few(std::collections::BTreeSet<u32>),
    Many(Vec<u64>),
}

impl Passed {
    /// Whether `cluster`, one of the volume's `clusters`, is passed for the
    /// first time; it is passed from now on.
    fn first(&mut self, cluster: u32, clusters: u32) -> bool {
        if let Self::Few(few) = self
            && few.len() >= FEW
        {
            let mut bits = vec![0u64; usize::try_from(clusters.div_ceil(64)).unwrap_or(0)];
            for passed in few.iter() {
                Self::marked(&mut bits, *passed);
            }
            *self = Self::Many(bits);
        }
        match self {
            Self::Few(few) => few.insert(cluster),
            Self::Many(bits) => Self::marked(bits, cluster),
        }
    }

    /// `cluster` marked in `bits`, and whether it was not before.
    fn marked(bits: &mut [u64], cluster: u32) -> bool {
        let index = cluster.saturating_sub(FIRST_CLUSTER);
        let word = usize::try_from(index / 64).unwrap_or(usize::MAX);
        let bit = 1u64 << (index % 64);
        bits.get_mut(word).is_none_or(|word| {
            let first = *word & bit == 0;
            *word |= bit;
            first
        })
    }
}

/// Which chain each cluster of a volume was given to first: the one record
/// of whose a cluster is, the check's ([`crate::check`]) and the reader's
/// walk of a tree ([`crate::read::Reader::files`]). The first walk that
/// reaches a cluster owns it; one that reaches it after is told whose it
/// is -- another chain's, or its own where it comes back -- and goes no
/// further, so that no cluster is walked or read for two chains.
///
/// It holds a place for each cluster within the bytes the volume was
/// opened in ([`Geometry::within`]) and none past them: as many as the
/// device holds, never as many as a boot sector merely says. Its places
/// are noughts the allocator hands over untouched, so a walk that gives
/// out few clusters touches little more of it than their own pages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owners(Vec<u32>);

impl Owners {
    /// The clusters of `geometry`'s volume, none of them given yet.
    #[must_use]
    pub fn of(geometry: &Geometry) -> Self {
        Self(vec![0; usize::try_from(geometry.within).unwrap_or(0)])
    }

    /// `cluster` given to `owner`, where it was nobody's. A number that is
    /// no cluster within the volume has no place to give: each walk that
    /// gives clusters -- the check's, the reader's -- refuses one as outside
    /// the volume before it gives it, by the same count of clusters this
    /// record is made of, so none is asked for; a build with debug
    /// assertions holds that, and one without leaves it nobody's.
    ///
    /// # Errors
    ///
    /// The owner it has already: another, or `owner` itself where its own
    /// chain comes back to it.
    pub fn give(&mut self, cluster: u32, owner: usize) -> Result<(), usize> {
        let place = cluster
            .checked_sub(FIRST_CLUSTER)
            .and_then(|index| self.0.get_mut(usize::try_from(index).ok()?));
        debug_assert!(
            place.is_some(),
            "cluster {cluster} given, which no walk gives: it is outside the volume"
        );
        let Some(place) = place else {
            return Ok(());
        };
        match *place {
            0 => {
                // Nought is nobody: an owner is kept as itself plus one.
                *place = u32::try_from(owner.saturating_add(1)).unwrap_or(u32::MAX);
                Ok(())
            }
            had => Err(had as usize - 1),
        }
    }

    /// Whose `cluster` is: none where it was given to nobody, or is no
    /// cluster within the volume.
    #[must_use]
    pub fn owner(&self, cluster: u32) -> Option<usize> {
        cluster
            .checked_sub(FIRST_CLUSTER)
            .and_then(|index| self.0.get(usize::try_from(index).ok()?))
            .filter(|had| **had != 0)
            .map(|had| *had as usize - 1)
    }
}

/// The state byte's bit a read-write mount sets and a clean unmount clears.
const HELD_FOR_WRITING: u8 = 0x01;

/// What a volume records of how it was last let go, in the two places
/// Microsoft's FAT specification (fatgen103) gives it: the boot sector's
/// `BS_Reserved1` byte, which Linux's driver keeps as the volume's state,
/// and the clean-shutdown and disk-error bits of the second entry of its
/// table, `FAT[1]` -- FAT16's bits 15 and 14, FAT32's 27 and 26; FAT12 has
/// none. A volume this crate writes is [`State::CLEAN`].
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

    /// The state of the volume of `kind` whose boot sector's first 512
    /// bytes are `boot` and whose table's second entry is `second_entry`.
    #[must_use]
    pub fn of(kind: Kind, boot: &[u8; 512], second_entry: u32) -> Self {
        let (byte, clean, sound) = match kind {
            Kind::Fat12 => (0x25, None, None),
            Kind::Fat16 => (0x25, Some(0x8000), Some(0x4000)),
            Kind::Fat32 => (0x41, Some(0x0800_0000), Some(0x0400_0000)),
        };
        let cleared = |bit: Option<u32>| bit.is_some_and(|bit| second_entry & bit == 0);
        Self {
            held_for_writing: boot[byte] & HELD_FOR_WRITING != 0,
            shut_down_uncleanly: cleared(clean),
            disk_error: cleared(sound),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Broken, Directory, FAT16_FEWEST, FAT32_FEWEST, FEW, FIRST_CLUSTER, Geometry, Kind, Link,
        Owners, Sector, State, Unusable, walk,
    };

    /// Verifies: REQ-BOOT-241. Technique: boundary. Oracle: specification.
    #[test]
    fn the_kind_is_the_count_of_clusters_alone() {
        // fatgen103's boundaries, either side.
        assert_eq!(Kind::of(1), Kind::Fat12);
        assert_eq!(Kind::of(4_084), Kind::Fat12);
        assert_eq!(Kind::of(4_085), Kind::Fat16);
        assert_eq!(Kind::of(65_524), Kind::Fat16);
        assert_eq!(Kind::of(65_525), Kind::Fat32);
        assert_eq!(FAT16_FEWEST - 1, Kind::Fat12.most_clusters());
        assert_eq!(FAT32_FEWEST - 1, Kind::Fat16.most_clusters());
        assert_eq!(Kind::Fat32.most_clusters(), 0x0FFF_FFF5);
        assert_eq!(
            [Kind::Fat12, Kind::Fat16, Kind::Fat32].map(Kind::word),
            ["FAT12", "FAT16", "FAT32"]
        );
    }

    /// Verifies: REQ-BOOT-242, REQ-BOOT-243. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn an_entry_says_what_fatgen103_says_its_value_means() {
        // (kind, value, on a volume of 100 clusters)
        for (kind, bad) in [
            (Kind::Fat12, 0x0FF7),
            (Kind::Fat16, 0xFFF7),
            (Kind::Fat32, 0x0FFF_FFF7),
        ] {
            assert_eq!(kind.link(0, 100), Link::Free);
            assert_eq!(kind.link(2, 100), Link::Next(2));
            assert_eq!(kind.link(101, 100), Link::Next(101));
            assert_eq!(kind.link(102, 100), Link::Reserved(102));
            assert_eq!(kind.link(1, 100), Link::Reserved(1));
            assert_eq!(kind.link(bad, 100), Link::Bad);
            assert_eq!(kind.link(bad + 1, 100), Link::End);
            assert_eq!(kind.link(kind.end(), 100), Link::End);
            assert_eq!(kind.last_cluster(), bad - 1);
        }
        // FAT32's top four bits are no part of the value.
        assert_eq!(Kind::Fat32.link(0xF000_0000, 100), Link::Free);
        assert_eq!(Kind::Fat32.link(0xF000_0005, 100), Link::Next(5));
    }

    /// Verifies: REQ-BOOT-241. Technique: partition. Oracle: specification.
    #[test]
    fn entries_are_packed_as_each_kind_packs_them() {
        // FAT12: clusters 0 to 3, two to three bytes; worked by hand from
        // fatgen103's packing (an even cluster's low twelve bits, an odd
        // one's high twelve).
        let mut table = vec![0u8; 6];
        for (cluster, value) in [(0, 0xFF8), (1, 0xFFF), (2, 0x003), (3, 0xABC)] {
            Kind::Fat12.set(&mut table, cluster, value);
        }
        assert_eq!(table, [0xF8, 0xFF, 0xFF, 0x03, 0xC0, 0xAB]);
        assert_eq!(Kind::Fat12.entries(&table, 4), [0xFF8, 0xFFF, 0x003, 0xABC]);
        // Setting one leaves its neighbour's half byte as it was.
        Kind::Fat12.set(&mut table, 2, 0x456);
        assert_eq!(Kind::Fat12.entries(&table, 4), [0xFF8, 0xFFF, 0x456, 0xABC]);
        let mut table = vec![0u8; 8];
        Kind::Fat16.set(&mut table, 3, 0xBEEF);
        assert_eq!(table[6..8], [0xEF, 0xBE]);
        assert_eq!(Kind::Fat16.entries(&table, 4)[3], 0xBEEF);
        // FAT32 keeps an entry's top four bits.
        let mut table = vec![0xF0u8; 8];
        Kind::Fat32.set(&mut table, 1, 0x0123_4567);
        assert_eq!(Kind::Fat32.entries(&table, 2)[1], 0xF123_4567);
        // How many bytes a table's entries take, and past what it holds,
        // nought.
        assert_eq!(Kind::Fat12.table_bytes(5), 8);
        assert_eq!(Kind::Fat16.table_bytes(5), 10);
        assert_eq!(Kind::Fat32.table_bytes(5), 20);
        assert_eq!(Kind::Fat32.entries(&[1, 0], 2), [0, 0]);
    }

    /// Verifies: REQ-BOOT-241. Technique: partition. Oracle: specification.
    #[test]
    fn a_sector_is_one_of_fat_s_four_sizes() {
        for size in Sector::ALL {
            assert_eq!(Sector::of(size.bytes()), Some(size));
        }
        for other in [0, 256, 520, 8_192] {
            assert_eq!(Sector::of(other), None);
        }
    }

    /// A boot sector's first 512 bytes, its state byte at `at` `state`.
    fn boot(at: usize, state: u8) -> [u8; 512] {
        let mut boot = [0u8; 512];
        boot[at] = state;
        boot[510] = 0x55;
        boot[511] = 0xAA;
        boot
    }

    /// Verifies: REQ-BOOT-243. Technique: partition. Oracle: specification.
    #[test]
    fn a_volume_let_go_cleanly_reads_clean() {
        // fatgen103: FAT[1] as a format writes it, both high bits set; the
        // state byte nought.
        assert_eq!(
            State::of(Kind::Fat32, &boot(0x41, 0), 0x0FFF_FFFF),
            State::CLEAN
        );
        assert_eq!(
            State::of(Kind::Fat32, &boot(0x41, 0), 0xFFFF_FFFF),
            State::CLEAN
        );
        assert_eq!(State::of(Kind::Fat16, &boot(0x25, 0), 0xFFFF), State::CLEAN);
        // FAT12 has no bits in FAT[1].
        assert_eq!(State::of(Kind::Fat12, &boot(0x25, 0), 0), State::CLEAN);
    }

    /// Verifies: REQ-BOOT-243. Technique: decision-table. Oracle: specification.
    #[test]
    fn each_mark_of_a_volume_not_let_go_is_read_where_the_specification_puts_it() {
        let held = State {
            held_for_writing: true,
            ..State::CLEAN
        };
        let unclean = State {
            shut_down_uncleanly: true,
            ..State::CLEAN
        };
        let errored = State {
            disk_error: true,
            ..State::CLEAN
        };
        // (kind, state byte's place, FAT[1] clean, without bit 'clean', without 'sound')
        for (kind, at, whole, unclean_entry, errored_entry) in [
            (Kind::Fat16, 0x25, 0xFFFF, 0x7FFF, 0xBFFF),
            (Kind::Fat32, 0x41, 0x0FFF_FFFF, 0x07FF_FFFF, 0x0BFF_FFFF),
        ] {
            assert_eq!(State::of(kind, &boot(at, 0x01), whole), held, "{kind:?}");
            // The byte's other bits are no part of it.
            assert_eq!(State::of(kind, &boot(at, 0x02), whole), State::CLEAN);
            assert_eq!(State::of(kind, &boot(at, 0), unclean_entry), unclean);
            assert_eq!(State::of(kind, &boot(at, 0), errored_entry), errored);
        }
        assert_eq!(State::of(Kind::Fat12, &boot(0x25, 0x01), 0), held);
        let every = State::of(Kind::Fat32, &boot(0x41, 0x01), 0x03FF_FFFF);
        assert_eq!(
            every,
            State {
                held_for_writing: true,
                shut_down_uncleanly: true,
                disk_error: true,
            }
        );
    }

    /// A FAT16 boot sector of 20,000 sectors, a sector a cluster, as fatgen103
    /// lays one out: one reserved sector, two tables of 79 sectors, a root of
    /// 512 entries.
    fn fat16() -> [u8; 512] {
        let mut boot = [0u8; 512];
        boot[11..13].copy_from_slice(&512u16.to_le_bytes());
        boot[13] = 1;
        boot[14..16].copy_from_slice(&1u16.to_le_bytes());
        boot[16] = 2;
        boot[17..19].copy_from_slice(&512u16.to_le_bytes());
        boot[19..21].copy_from_slice(&20_000u16.to_le_bytes());
        boot[22..24].copy_from_slice(&79u16.to_le_bytes());
        boot[510..].copy_from_slice(&[0x55, 0xAA]);
        boot
    }

    /// Verifies: REQ-BOOT-242. Technique: partition. Oracle: specification.
    #[test]
    fn each_number_no_fat_volume_has_is_its_own_refusal() {
        let bytes = 20_000 * 512;
        let geometry = Geometry::of(&fat16(), bytes).expect("a FAT16 volume");
        assert_eq!(
            (geometry.kind, geometry.counted),
            (Kind::Fat16, Kind::Fat16)
        );
        assert_eq!(geometry.state_byte(), 0x25);
        assert_eq!(
            geometry.root,
            Directory::Region {
                at: 159 * 512,
                entries: 512
            }
        );
        let with = |at: usize, value: &[u8]| {
            let mut boot = fat16();
            boot[at..at + value.len()].copy_from_slice(value);
            Geometry::of(&boot, bytes)
        };
        assert_eq!(with(13, &[3]), Err(Unusable::ClusterSectors(3)));
        assert_eq!(with(13, &[0]), Err(Unusable::ClusterSectors(0)));
        assert_eq!(with(14, &[0, 0]), Err(Unusable::Unreserved));
        assert_eq!(with(16, &[0]), Err(Unusable::Untabled));
        assert_eq!(
            with(17, &[0, 0]),
            Err(Unusable::Root {
                laid_out_as_fat32: false,
                entries: 0
            })
        );
        // A FAT32 layout -- the 16-bit table size nought -- with a root
        // region, and one whose root is no cluster it has.
        let mut fat32 = fat16();
        fat32[22..24].copy_from_slice(&[0, 0]);
        fat32[36..40].copy_from_slice(&160u32.to_le_bytes());
        assert_eq!(
            Geometry::of(&fat32, bytes),
            Err(Unusable::Root {
                laid_out_as_fat32: true,
                entries: 512
            })
        );
        fat32[17..19].copy_from_slice(&[0, 0]);
        fat32[44..48].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(Geometry::of(&fat32, bytes), Err(Unusable::RootOutside(1)));
        fat32[44..48].copy_from_slice(&2u32.to_le_bytes());
        let read = Geometry::of(&fat32, bytes).expect("FAT32 by its layout");
        assert_eq!((read.kind, read.counted), (Kind::Fat32, Kind::Fat16));
        assert_eq!(read.state_byte(), 0x41);
        // A FAT16 layout of FAT32's count: its 16-bit entries name too few.
        let mut large = fat16();
        large[19..21].copy_from_slice(&[0, 0]);
        large[32..36].copy_from_slice(&200_000u32.to_le_bytes());
        large[22..24].copy_from_slice(&u16::MAX.to_le_bytes());
        assert!(matches!(
            Geometry::of(&large, u64::from(u32::MAX)),
            Err(Unusable::Kind(clusters)) if clusters >= FAT32_FEWEST
        ));
    }

    /// A boot sector of sectors of `sector` bytes, a sector a cluster:
    /// `reserved` sectors, two tables of `table` sectors each, a root region
    /// of `root` entries -- none makes it FAT32's layout, its root at
    /// cluster 2 -- and `sectors` in all.
    fn laid(sector: u16, reserved: u16, root: u16, sectors: u32, table: u32) -> [u8; 512] {
        let mut boot = [0u8; 512];
        boot[11..13].copy_from_slice(&sector.to_le_bytes());
        boot[13] = 1;
        boot[14..16].copy_from_slice(&reserved.to_le_bytes());
        boot[16] = 2;
        boot[17..19].copy_from_slice(&root.to_le_bytes());
        boot[32..36].copy_from_slice(&sectors.to_le_bytes());
        if root == 0 {
            boot[36..40].copy_from_slice(&table.to_le_bytes());
            boot[44..48].copy_from_slice(&2u32.to_le_bytes());
        } else {
            boot[22..24].copy_from_slice(&u16::try_from(table).expect("small").to_le_bytes());
        }
        boot[510..].copy_from_slice(&[0x55, 0xAA]);
        boot
    }

    /// One row of the cluster table: the kind, the sector, the reserved
    /// sectors, the root's entries, the sectors, a table's sectors, and the
    /// bytes clusters 2, 3 and the last start at.
    type Placed = (Kind, u16, u16, u16, u32, u32, [(u32, u64); 3]);

    /// Verifies: REQ-BOOT-241, REQ-BOOT-242. Technique: decision-table, boundary. Oracle: specification.
    #[test]
    fn each_cluster_starts_where_fatgen103_puts_it_on_each_kind_and_sector() {
        // fatgen103: the data region starts past the reserved sectors, the
        // tables and the root region (RootDirSectors, rounded up to whole
        // sectors), and cluster N at (N - 2) clusters into it. Worked by
        // hand: FAT12 at 512, (1 + 2 * 12 + 32) sectors = 29,184 bytes; its
        // 3,943 clusters end at cluster 3,944, (3,944 - 2) * 512 further.
        let table: [Placed; 6] = [
            (
                Kind::Fat12,
                512,
                1,
                512,
                4_000,
                12,
                [(2, 29_184), (3, 29_696), (3_944, 2_047_488)],
            ),
            (
                Kind::Fat12,
                4_096,
                1,
                512,
                4_000,
                2,
                [(2, 36_864), (3, 40_960), (3_992, 16_379_904)],
            ),
            (
                Kind::Fat16,
                512,
                1,
                512,
                5_000,
                20,
                [(2, 37_376), (3, 37_888), (4_928, 2_559_488)],
            ),
            (
                Kind::Fat16,
                4_096,
                1,
                512,
                5_000,
                3,
                [(2, 45_056), (3, 49_152), (4_990, 20_475_904)],
            ),
            (
                Kind::Fat32,
                512,
                32,
                0,
                70_000,
                544,
                [(2, 573_440), (3, 573_952), (68_881, 35_839_488)],
            ),
            (
                Kind::Fat32,
                4_096,
                32,
                0,
                70_000,
                69,
                [(2, 696_320), (3, 700_416), (69_831, 286_715_904)],
            ),
        ];
        for (kind, sector, reserved, root, sectors, table_sectors, clusters) in table {
            let bytes = u64::from(sectors) * u64::from(sector);
            let geometry =
                Geometry::of(&laid(sector, reserved, root, sectors, table_sectors), bytes)
                    .expect("a volume");
            assert_eq!(geometry.kind, kind, "{kind:?} at {sector}");
            // The last of them is the last the volume has.
            assert_eq!(geometry.clusters + 1, clusters[2].0, "{kind:?} at {sector}");
            for (cluster, at) in clusters {
                assert_eq!(
                    geometry.cluster_at(cluster),
                    at,
                    "{kind:?} at {sector}: {cluster}"
                );
                assert_eq!(
                    super::cluster_at(geometry.data_at, geometry.cluster, cluster),
                    at
                );
            }
        }
    }

    /// Verifies: REQ-BOOT-242, REQ-BOOT-243. Technique: decision-table. Oracle: specification.
    #[test]
    fn fat32_s_table_in_use_is_the_one_its_flags_name_where_mirroring_is_off() {
        let bytes = 70_000 * 512;
        let flagged = |flags: u16| {
            let mut boot = laid(512, 32, 0, 70_000, 544);
            boot[40..42].copy_from_slice(&flags.to_le_bytes());
            Geometry::of(&boot, bytes)
        };
        // Mirroring on, whatever bits 0 to 3 say: every table kept alike.
        for flags in [0x0000, 0x0001] {
            let geometry = flagged(flags).expect("a volume");
            assert_eq!(geometry.active, None);
            assert_eq!(geometry.table_in_use(), geometry.table_at);
            assert_eq!(geometry.kept_tables(), 0..2);
        }
        // Off, the second table alone in use.
        let geometry = flagged(0x0081).expect("a volume");
        assert_eq!(geometry.active, Some(1));
        assert_eq!(geometry.table_in_use(), (32 + 544) * 512);
        assert_eq!(geometry.kept_tables(), 1..2);
        assert_eq!(flagged(0x0080).expect("a volume").kept_tables(), 0..1);
        // A table it does not have.
        assert_eq!(
            flagged(0x0082),
            Err(Unusable::ActiveTable {
                active: 2,
                tables: 2
            })
        );
        // FAT12's and FAT16's byte 40 is their serial's: no flags.
        let mut boot = fat16();
        boot[40] = 0x81;
        assert_eq!(
            Geometry::of(&boot, 20_000 * 512).expect("FAT16").active,
            None
        );
    }

    /// Verifies: REQ-BOOT-242. Technique: boundary. Oracle: specification.
    #[test]
    fn a_walk_finds_a_loop_however_long_the_chain_before_it_and_stops_at_its_bounds() {
        let clusters = 20_000;
        // A chain from 2 through `last`, whose last links back to `to`, or
        // ends.
        let chain = |last: u32, to: Option<u32>| {
            move |cluster: u32| -> Result<u32, std::io::Error> {
                Ok(if cluster < last {
                    cluster + 1
                } else {
                    to.unwrap_or(0x0FFF_FFFF)
                })
            }
        };
        let few = u32::try_from(FEW).expect("small");
        for last in [100, few + 1, few + 2, 10_000] {
            let walked =
                walk((Kind::Fat32, clusters), 2, usize::MAX, chain(last, None)).expect("a chain");
            assert_eq!(
                walked.clusters.len(),
                usize::try_from(last - 1).expect("small")
            );
            assert!(!walked.further);
            for to in [2, last / 2, last] {
                assert!(matches!(
                    walk((Kind::Fat32, clusters), 2, usize::MAX, chain(last, Some(to))),
                    Err(Broken::Looped(cluster)) if cluster == to
                ));
            }
        }
        // Past the volume's clusters, past the most asked for, and nought.
        assert!(matches!(
            walk((Kind::Fat32, 50), 2, usize::MAX, chain(100, None)),
            Err(Broken::Outside(52))
        ));
        let most = walk((Kind::Fat32, clusters), 2, 10, chain(100, None)).expect("a chain");
        assert_eq!((most.clusters.len(), most.further), (10, true));
        let none = walk((Kind::Fat32, clusters), 0, usize::MAX, chain(100, None)).expect("none");
        assert_eq!((none.clusters.len(), none.further), (0, false));
    }

    /// Verifies: REQ-BOOT-242, REQ-BOOT-243. Technique: boundary. Oracle: specification.
    #[test]
    fn a_cluster_is_its_first_owner_s_and_the_record_is_as_large_as_the_device() {
        // A volume that says some 19,800 clusters, opened in the bytes of
        // 100 of them past its tables: the record has a place for those 100.
        let laid = Geometry::of(&fat16(), 20_000 * 512).expect("FAT16");
        let geometry =
            Geometry::of(&fat16(), laid.data_at + 100 * u64::from(laid.cluster)).expect("FAT16");
        assert!(geometry.clusters > 19_000);
        assert_eq!(geometry.within, 100);
        let mut owners = Owners::of(&geometry);
        assert_eq!(owners.0.len(), 100);
        assert_eq!(owners.give(FIRST_CLUSTER, 0), Ok(()));
        assert_eq!(owners.give(101, 7), Ok(()));
        // Its owner's again, or another's: the owner it has, either way.
        assert_eq!(owners.give(FIRST_CLUSTER, 0), Err(0));
        assert_eq!(owners.give(101, 3), Err(7));
        assert_eq!(
            (
                owners.owner(FIRST_CLUSTER),
                owners.owner(101),
                owners.owner(50)
            ),
            (Some(0), Some(7), None)
        );
        // Past the volume's bytes, and below its first cluster: no place,
        // and nobody's.
        for outside in [0, 1, 102, u32::MAX] {
            assert_eq!(owners.owner(outside), None);
        }
    }
}
