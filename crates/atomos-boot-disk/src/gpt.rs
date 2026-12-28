// SPDX-License-Identifier: Apache-2.0

//! A GUID partition table, for the disk images this project writes.
//!
//! One function from a list of partitions to the bytes a disk begins and ends
//! with. A table of atomos's own is written once, whole, like everything else
//! in this crate ([decision 0010](../../../docs/decisions/0010-the-tree-is-data.md)).
//! The one table edited is another system's disk's, which the slots go
//! beside ([decision 0061](../../../docs/decisions/0061-the-system-on-partitions-of-its-own.md)):
//! [`read`] takes it as it is, and [`Found::with`] adds partitions in its
//! free entries, every entry it held kept byte for byte. Nothing here
//! resizes or moves a partition.
//!
//! ## What a GPT actually is
//!
//! Five things, and the last two are the first two again:
//!
//! | Where | What |
//! | --- | --- |
//! | LBA 0 | A **protective MBR**: one partition of type `0xEE` covering the disk, so that a tool which only understands MBR sees "something owns all of this" rather than free space |
//! | LBA 1 | The **primary header**: where the entries are, how many, how big, and two CRCs |
//! | LBA 2 onwards | The **entry array**: 128 bytes per partition, 128 entries by convention -- 16 KiB, 32 sectors of 512 bytes or 4 of 4096 |
//! | The sectors before the last | The **backup entry array** |
//! | Last LBA | The **backup header**: the primary with where it is and where the other is swapped, and pointing at the backup entries |
//!
//! ## Counted in the disk's own sectors
//!
//! Every address is a logical block address: a number of the disk's logical
//! sectors, 512 bytes or 4096 ([`sector::Size`]). The same table on a disk
//! of 4096-byte sectors has its header at byte 4096, not 512, its entries in
//! four sectors rather than thirty-two, and its first usable sector the
//! sixth -- which is why a table is written for the sector size of the disk
//! it goes on, and read in it: a table of the other size is no table there.
//!
//! The backup is not optional. A disk with only a primary header is one that
//! `sfdisk` and the kernel both complain about, and firmware is entitled to
//! prefer the backup — so both are written and they agree.
//!
//! ## Why the identifiers are derived and never random
//!
//! A GPT needs a GUID for the disk and one for every partition. The obvious way
//! to make one is randomly, and that would put a fresh identifier on every
//! disk -- so one disk written twice would differ, which is the §13 defect
//! this project is built to avoid.
//!
//! So a [`Guid`] arrives here as **data**. Choosing it is the caller's
//! business: the disk's and the ESP's are derived from the machine
//! (`atomos_installer::layout`), a pool member's is the installer's or the
//! build's list's (Q-370, decision 0141). This crate's job is the bytes.
//!
//! ## The mixed endianness, which is the one real trap
//!
//! A GUID is printed as `C12A7328-F81F-11D2-BA4B-00A0C93EC93B` and stored with
//! its **first three groups little-endian** and the last two as written. A table
//! whose type GUIDs are byte-reversed looks perfectly well-formed and identifies
//! every partition as something else, so the conversion happens in exactly one
//! place, the one UUID's (`atomos_uuid::Uuid::gpt_bytes`), and the tests check
//! it against the bytes a real ESP has on disk.

use atomos_uuid::Uuid;

use crate::sector;

/// How many entries the array holds.
///
/// A hundred and twenty-eight, which is what every tool writes and what the
/// specification's own minimum works out to: 16 KiB of entries.
const ENTRIES: usize = 128;

/// How large one entry is.
const ENTRY: usize = 128;

/// How many bytes the entry array takes: a whole number of sectors of
/// either size.
const ARRAY: usize = ENTRIES * ENTRY;

/// The first sector a partition may start on, on a disk of `sector`-byte
/// sectors: past the protective MBR, the header, and the sectors the entry
/// array takes -- 34 of 512 bytes, 6 of 4096.
#[must_use]
pub fn first_usable(sector: sector::Size) -> u64 {
    2 + ARRAY as u64 / sector.bytes()
}

/// How many bytes the front of a disk of `sector`-byte sectors holds for its
/// table, up to its first usable sector: what [`Written::front`] is, and
/// what [`read`] is given.
#[must_use]
pub fn front_bytes(sector: sector::Size) -> usize {
    usize::try_from(first_usable(sector) * sector.bytes()).unwrap_or(usize::MAX)
}

/// One sector of `sector`'s size, as a length.
fn length(sector: sector::Size) -> usize {
    usize::try_from(sector.bytes()).unwrap_or(usize::MAX)
}

/// The signature a header begins with: `EFI PART`.
const SIGNATURE: &[u8; 8] = b"EFI PART";

/// Revision 1.0, as the specification writes it.
const REVISION: u32 = 0x0001_0000;

/// How large the header is. Ninety-two bytes, and the CRC covers exactly that
/// many — a header CRC taken over the whole sector is the classic way to write a
/// table every tool calls corrupt.
const HEADER: u32 = 92;

/// A GUID, in the byte order a table holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Guid([u8; 16]);

impl Guid {
    /// The sixteen bytes as they are stored.
    #[must_use]
    pub const fn bytes(self) -> [u8; 16] {
        self.0
    }

    /// The GUID that stores `uuid`: its first three groups little-endian,
    /// the last two as written, by the one conversion (`atomos_uuid`).
    #[must_use]
    pub const fn of(uuid: Uuid) -> Self {
        Self(uuid.gpt_bytes())
    }

    /// The UUID it stores.
    #[must_use]
    pub const fn uuid(self) -> Uuid {
        Uuid::from_gpt_bytes(self.0)
    }

    /// From sixteen bytes that are already in storage order.
    ///
    /// For a caller that derived them: a digest is bytes, and a GUID derived from
    /// one is that digest's first sixteen with the variant bits set.
    #[must_use]
    pub fn from_bytes(mut bytes: [u8; 16]) -> Self {
        // Version 4 and variant 1, so that what is written is a well-formed
        // GUID rather than sixteen bytes that look like one. The version is
        // the high four bits of the third group, which is stored little-endian
        // -- so it is in the second of its two bytes, not the first.
        bytes[7] = (bytes[7] & 0x0F) | 0x40;
        bytes[8] = (bytes[8] & 0x3F) | 0x80;
        Self(bytes)
    }

    /// From sixteen bytes as another's table, a boot entry or a firmware's
    /// event log stored them, kept as they are: what was read, written back
    /// unchanged.
    #[must_use]
    pub const fn stored(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// The usual written form, in lower case as the kernel and `blkid` say a
    /// partition's -- `c12a7328-f81f-11d2-ba4b-00a0c93ec93b`: the UUID it
    /// stores, written as the one UUID is.
    #[must_use]
    pub fn written(self) -> String {
        self.uuid().to_string()
    }

    /// From a UUID's sixteen bytes in the order it is written, as they are and
    /// with no bit set: the first three groups reversed into the order a
    /// table stores them. What a partition whose UUID the Discoverable
    /// Partitions Specification derives from a root hash carries, so that
    /// `blkid` says the UUID the hash names.
    #[must_use]
    pub const fn from_uuid(written: [u8; 16]) -> Self {
        Self::of(Uuid::from_bytes(written))
    }
}

/// The partition types this project writes.
///
/// A closed list rather than a free field: a type GUID is what tells firmware and
/// systemd what a partition is *for*, and one somebody typed is one nothing
/// mounts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// An EFI System Partition. What firmware reads, and the only partition a
    /// UKI machine needs to start.
    EfiSystem,
    /// A member of a pool the machine creates at its first start (Q-370):
    /// atomos's own type, which marks it as one and says its name is the
    /// pool's and the member's number, `atomos_image::disk::member`. The machine
    /// creates the pool only on partitions of this type, and only where
    /// they are empty (`atomos_pools_model`).
    PoolMember,
    /// A root filesystem for x86-64, as the Discoverable Partitions
    /// Specification names it: a slot of the system image (decision 0061).
    Root,
    /// The dm-verity data of a root filesystem for x86-64: a slot's verity
    /// partition, its hash tree and its parity.
    RootVerity,
    /// A filesystem of Linux's, as the specification names one with no
    /// place of its own: what another system keeps its data on, and what a
    /// medium holding an update to atomos is (decision 0061).
    LinuxData,
}

impl Kind {
    /// The type GUID, as the specification writes it: UEFI 2.10 §5.3.3's
    /// ESP, atomos's own pool member, and the Discoverable Partitions
    /// Specification's x86-64 root, its verity and Linux's data, each held
    /// to its written form by a test.
    #[must_use]
    pub const fn guid(self) -> Guid {
        Guid::of(Uuid::from_bytes(match self {
            // C12A7328-F81F-11D2-BA4B-00A0C93EC93B
            Self::EfiSystem => [
                0xC1, 0x2A, 0x73, 0x28, 0xF8, 0x1F, 0x11, 0xD2, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E,
                0xC9, 0x3B,
            ],
            // A9BFC33B-A71F-4296-B2BF-445DBABB14DC
            Self::PoolMember => [
                0xA9, 0xBF, 0xC3, 0x3B, 0xA7, 0x1F, 0x42, 0x96, 0xB2, 0xBF, 0x44, 0x5D, 0xBA, 0xBB,
                0x14, 0xDC,
            ],
            // 4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709
            Self::Root => [
                0x4F, 0x68, 0xBC, 0xE3, 0xE8, 0xCD, 0x4D, 0xB1, 0x96, 0xE7, 0xFB, 0xCA, 0xF9, 0x84,
                0xB7, 0x09,
            ],
            // 2C7357ED-EBD2-46D9-AEC1-23D437EC2BF5
            Self::RootVerity => [
                0x2C, 0x73, 0x57, 0xED, 0xEB, 0xD2, 0x46, 0xD9, 0xAE, 0xC1, 0x23, 0xD4, 0x37, 0xEC,
                0x2B, 0xF5,
            ],
            // 0FC63DAF-8483-4772-8E79-3D69D8477DE4
            Self::LinuxData => [
                0x0F, 0xC6, 0x3D, 0xAF, 0x84, 0x83, 0x47, 0x72, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47,
                0x7D, 0xE4,
            ],
        }))
    }
}

/// One partition, in sectors.
#[derive(Debug, Clone)]
pub struct Partition {
    /// What it is for.
    pub kind: Kind,
    /// Its own identifier, derived by the caller and stable across builds.
    pub guid: Guid,
    /// Its first sector, counting from zero.
    pub first: u64,
    /// How many sectors it holds.
    pub sectors: u64,
    /// The name a tool shows, up to 36 characters.
    pub name: String,
}

/// A whole table.
#[derive(Debug, Clone)]
pub struct Table {
    /// The disk's own identifier.
    pub guid: Guid,
    /// The size of the disk's logical sector, which every number here
    /// counts in.
    pub sector: sector::Size,
    /// How many sectors the disk holds, including the two copies of the table.
    pub sectors: u64,
    /// What is on it, in the order the entries are written.
    pub partitions: Vec<Partition>,
}

/// Why a table's partitions are not ones a disk can hold: what [`write()`]
/// and [`Found::with`] refuse to write, and what [`read`] refuses of a
/// table it is given ([`Malformed::Partition`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A disk too small to hold a table, let alone anything else.
    #[error(
        "a disk of {sectors} sectors cannot hold a partition table: the two copies and the \
         first usable sector need {needed}"
    )]
    TooSmall {
        /// What was asked for.
        sectors: u64,
        /// What a table needs before anything is on it.
        needed: u64,
    },

    /// A partition that does not fit where it was put.
    #[error(
        "the partition {name:?} runs from sector {first} to {last}, and the disk's last usable \
         sector is {usable}. A table that says a partition is where it is not is a disk every \
         tool reads differently"
    )]
    OutOfRange {
        /// Which one.
        name: String,
        /// Its first sector.
        first: u64,
        /// Its last.
        last: u64,
        /// The last sector a partition may end on.
        usable: u64,
    },

    /// Two partitions on the same sectors.
    #[error(
        "the partitions {first:?} and {second:?} overlap. Two partitions on one sector is a \
         disk whose contents depend on which one something wrote last"
    )]
    Overlap {
        /// The earlier one.
        first: String,
        /// The one that starts inside it.
        second: String,
    },

    /// A partition before the first usable sector, of no size, ending
    /// before it begins, or ending past the last sector a number of 64 bits
    /// counts.
    #[error("the partition {name:?} {why}")]
    Impossible {
        /// Which one.
        name: String,
        /// What is wrong with it.
        why: &'static str,
    },

    /// A name the entry cannot hold.
    #[error(
        "the partition name {name:?} is {length} UTF-16 units long, and an entry holds 36. \
         A name that was quietly cut is a partition somebody looks for and does not find"
    )]
    Name {
        /// The name.
        name: String,
        /// How long it is, in the units an entry counts.
        length: usize,
    },

    /// More partitions than the array holds.
    #[error("{asked} partitions, and the entry array holds {ENTRIES}")]
    TooMany {
        /// How many were asked for.
        asked: usize,
    },
}

/// The bytes at the front of the disk, and the bytes at the end.
///
/// Two pieces rather than a whole disk image, because what is between them is
/// the partitions themselves and this crate does not hold a disk in memory twice
/// (§14 — a build assembles in memory, and an image is large).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    /// LBA 0 to the last before the first usable: the protective MBR, the
    /// primary header and the entry array.
    pub front: Vec<u8>,
    /// The sectors at the end: the backup entry array and the backup
    /// header, the disk's last sector.
    pub back: Vec<u8>,
}

impl Written {
    /// How many sectors the back takes on a disk of `sector`-byte sectors:
    /// 33 of 512 bytes, 5 of 4096.
    #[must_use]
    pub fn reserved_at_the_end(sector: sector::Size) -> u64 {
        first_usable(sector) - 1
    }
}

/// Write a table for this disk.
///
/// # Errors
///
/// [`Error`], naming the partition and what is wrong with it. Every check here is
/// about a table that would be *well-formed and wrong*: a partition outside the
/// disk, two on the same sectors, a name that would have to be cut.
pub fn write(table: &Table) -> Result<Written, Error> {
    let sector = table.sector;
    let needed = first_usable(sector) + Written::reserved_at_the_end(sector) + 1;
    if table.sectors < needed {
        return Err(Error::TooSmall {
            sectors: table.sectors,
            needed,
        });
    }
    if table.partitions.len() > ENTRIES {
        return Err(Error::TooMany {
            asked: table.partitions.len(),
        });
    }

    // The last sector the disk has is the backup header's, and the one before
    // that is where the backup array ends.
    let last = table.sectors - 1;
    let last_usable = last - Written::reserved_at_the_end(sector);
    let extents = checked(
        table.partitions.iter().map(Claim::counted),
        (first_usable(sector), last_usable),
    )
    .map_err(|(_, error)| error)?;

    let entries = entry_array(&table.partitions, &extents)?;
    let entries_crc = crc32(&entries);

    // LBA 2 for the primary, and the array's own length back from the backup
    // header for the other copy.
    let backup_array = last - Written::reserved_at_the_end(sector) + 1;
    let primary = header_bytes(
        table,
        &Layout {
            self_lba: 1,
            other_lba: last,
            entries_lba: 2,
            last_usable,
            entries_crc,
        },
    );
    let backup = header_bytes(
        table,
        &Layout {
            self_lba: last,
            other_lba: 1,
            entries_lba: backup_array,
            last_usable,
            entries_crc,
        },
    );

    let mut front = protective_mbr(sector, table.sectors);
    front.extend_from_slice(&primary);
    front.extend_from_slice(&entries);
    debug_assert_eq!(front.len(), front_bytes(sector));

    let mut back = entries;
    back.extend_from_slice(&backup);

    Ok(Written { front, back })
}

/// What differs between the two copies of one header.
struct Layout {
    /// Which sector this header is in.
    self_lba: u64,
    /// Which sector the other one is in.
    other_lba: u64,
    /// Where this copy's entry array is.
    entries_lba: u64,
    /// The last sector a partition may end on.
    last_usable: u64,
    /// The CRC of the entry array, which both copies share because both copies
    /// of the array are identical.
    entries_crc: u32,
}

/// The sectors one partition holds, from its first to its last, both
/// included, as its entry stores them (the UEFI Specification 2.10, 5.3.3:
/// `StartingLBA` and `EndingLBA`).
///
/// Made only by the one check of a table's partitions, so that an extent is
/// always one that check found inside its table's usable sectors (5.3.2:
/// `FirstUsableLBA` to `LastUsableLBA`, both included): its first no later
/// than its last, its first past the table's own entries, its last before
/// the sectors the backup's entries take before the place its header says
/// the backup is. Which is why [`Self::sectors`] and [`Self::end`] are
/// numbers and never an overflow, whatever a disk held. Whether that place
/// is the disk's last sector -- and so every extent a stretch of the disk,
/// in bytes too -- is [`Found::written_for`]'s to say, which a caller asks
/// before it counts in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    first: u64,
    last: u64,
}

impl Extent {
    /// Its first sector.
    #[must_use]
    pub fn first(self) -> u64 {
        self.first
    }

    /// Its last sector, which it holds.
    #[must_use]
    pub fn last(self) -> u64 {
        self.last
    }

    /// How many sectors it holds: at least one.
    #[must_use]
    pub fn sectors(self) -> u64 {
        self.last - self.first + 1
    }

    /// The sector after its last: where a partition right after it begins.
    #[must_use]
    pub fn end(self) -> u64 {
        self.last + 1
    }
}

/// What a partition says of where it lies, before the check: its name, its
/// first sector, and its last -- or why it has none.
pub(crate) struct Claim<'a> {
    name: &'a str,
    first: u64,
    last: Result<u64, &'static str>,
}

impl<'a> Claim<'a> {
    /// A partition to be written, counted from its first sector in sectors.
    fn counted(partition: &'a Partition) -> Self {
        let last = match partition.sectors.checked_sub(1) {
            None => Err("has no sectors, and a partition of no size is one nothing can be put in"),
            Some(more) => partition
                .first
                .checked_add(more)
                .ok_or("ends past the last sector a number of 64 bits counts"),
        };
        Self {
            name: &partition.name,
            first: partition.first,
            last,
        }
    }

    /// A partition as an entry stores it: its first sector and its last.
    pub(crate) fn stored(name: &'a str, first: u64, last: u64) -> Self {
        Self {
            name,
            first,
            last: if last < first {
                Err("ends before it begins")
            } else {
                Ok(last)
            },
        }
    }
}

/// Every reason a table would be well-formed and wrong, of a table whose
/// partitions may lie from the first of `usable` to its last, both
/// included -- the one check of a table's partitions, of one to be written
/// and of one read alike (the UEFI Specification 2.10, 5.3.2 and 5.3.3:
/// each partition inside the usable sectors, its first no later than its
/// last, and no two of them on one sector): each partition's extent, in
/// order, or the place of the first that is refused and why.
pub(crate) fn checked<'a>(
    claims: impl IntoIterator<Item = Claim<'a>>,
    (first_usable, last_usable): (u64, u64),
) -> Result<Vec<Extent>, (usize, Error)> {
    let mut placed: Vec<(Extent, &str)> = Vec::new();

    for (index, claim) in claims.into_iter().enumerate() {
        let refused = |error| Err((index, error));
        let last = match claim.last {
            Ok(last) => last,
            Err(why) => {
                return refused(Error::Impossible {
                    name: claim.name.to_owned(),
                    why,
                });
            }
        };
        if claim.first < first_usable {
            return refused(Error::Impossible {
                name: claim.name.to_owned(),
                why: "starts before the first sector its table lets a partition use",
            });
        }
        if last > last_usable {
            return refused(Error::OutOfRange {
                name: claim.name.to_owned(),
                first: claim.first,
                last,
                usable: last_usable,
            });
        }
        if let Some((_, name)) = placed
            .iter()
            .find(|(other, _)| claim.first <= other.last && last >= other.first)
        {
            return refused(Error::Overlap {
                first: (*name).to_owned(),
                second: claim.name.to_owned(),
            });
        }
        placed.push((
            Extent {
                first: claim.first,
                last,
            },
            claim.name,
        ));
    }
    Ok(placed.into_iter().map(|(extent, _)| extent).collect())
}

/// One header, ninety-two bytes of meaning in a sector of zeroes.
fn header_bytes(table: &Table, layout: &Layout) -> Vec<u8> {
    let mut sector = vec![0u8; length(table.sector)];
    sector[0..8].copy_from_slice(SIGNATURE);
    sector[8..12].copy_from_slice(&REVISION.to_le_bytes());
    sector[12..16].copy_from_slice(&HEADER.to_le_bytes());
    // 16..20 is the header's own CRC, computed last over these bytes with it
    // zero -- which is why it is written after everything else.
    sector[24..32].copy_from_slice(&layout.self_lba.to_le_bytes());
    sector[32..40].copy_from_slice(&layout.other_lba.to_le_bytes());
    sector[40..48].copy_from_slice(&first_usable(table.sector).to_le_bytes());
    sector[48..56].copy_from_slice(&layout.last_usable.to_le_bytes());
    sector[56..72].copy_from_slice(&table.guid.bytes());
    sector[72..80].copy_from_slice(&layout.entries_lba.to_le_bytes());
    let entries = u32::try_from(ENTRIES).unwrap_or(u32::MAX);
    let entry = u32::try_from(ENTRY).unwrap_or(u32::MAX);
    sector[80..84].copy_from_slice(&entries.to_le_bytes());
    sector[84..88].copy_from_slice(&entry.to_le_bytes());
    sector[88..92].copy_from_slice(&layout.entries_crc.to_le_bytes());

    let crc = crc32(&sector[0..HEADER as usize]);
    sector[16..20].copy_from_slice(&crc.to_le_bytes());
    sector
}

/// The entry array: one entry per partition, at the extent [`checked`]
/// found it at, then zeroes to the end.
fn entry_array(partitions: &[Partition], extents: &[Extent]) -> Result<Vec<u8>, Error> {
    let mut array = vec![0u8; ARRAY];

    for (index, (partition, extent)) in partitions.iter().zip(extents).enumerate() {
        let at = index * ENTRY;
        let entry = &mut array[at..at + ENTRY];
        entry[0..16].copy_from_slice(&partition.kind.guid().bytes());
        entry[16..32].copy_from_slice(&partition.guid.bytes());
        entry[32..40].copy_from_slice(&extent.first.to_le_bytes());
        entry[40..48].copy_from_slice(&extent.last.to_le_bytes());
        // 48..56 are the attributes, and every one of them is off: nothing this
        // project writes is required-to-function, read-only or hidden, and a bit
        // set here is one somebody has to explain later.

        // The name is UTF-16, little-endian, 36 units at most. Counted in units
        // rather than characters, because that is what the entry holds.
        let units: Vec<u16> = partition.name.encode_utf16().collect();
        if units.len() > 36 {
            return Err(Error::Name {
                name: partition.name.clone(),
                length: units.len(),
            });
        }
        for (position, unit) in units.iter().enumerate() {
            let to = 56 + position * 2;
            entry[to..to + 2].copy_from_slice(&unit.to_le_bytes());
        }
    }

    Ok(array)
}

/// The protective MBR: one entry of type `0xEE` covering the whole disk, in
/// the first 512 bytes of its first sector -- where an MBR is on a disk of
/// any sector size -- and noughts in the rest of it.
///
/// Its purpose is entirely defensive. A tool that understands only MBR sees a
/// partition of an unknown type filling the disk, and therefore sees no free
/// space to offer somebody — which is the difference between a disk that is left
/// alone and one that gets helpfully repartitioned.
fn protective_mbr(size: sector::Size, sectors: u64) -> Vec<u8> {
    let mut sector = vec![0u8; length(size)];

    // The first entry, at the usual offset.
    let entry = &mut sector[446..462];
    // Not bootable: firmware that reads a GPT does not look here, and one that
    // does not read a GPT has nothing here it could start.
    entry[0] = 0x00;
    // The CHS address of the first sector, in the form every tool writes for a
    // disk nobody addresses that way any more: sector 2 of cylinder 0, head 0.
    entry[1] = 0x00;
    entry[2] = 0x02;
    entry[3] = 0x00;
    entry[4] = 0xEE;
    // The CHS address of the last sector: the all-ones form, which means "more
    // than this notation can say".
    entry[5] = 0xFF;
    entry[6] = 0xFF;
    entry[7] = 0xFF;
    entry[8..12].copy_from_slice(&1u32.to_le_bytes());
    // Everything after LBA 0, or as much of it as thirty-two bits can hold: a
    // disk of more sectors -- two tebibytes of 512 bytes, sixteen of 4096 --
    // says 0xFFFFFFFF here, which is what the specification asks for.
    let covered = u32::try_from(sectors - 1).unwrap_or(u32::MAX);
    sector[458..462].copy_from_slice(&covered.to_le_bytes());

    sector[510] = 0x55;
    sector[511] = 0xAA;
    sector
}

/// CRC-32 as every part of a GPT wants it: the reflected IEEE polynomial,
/// the one `zlib` and Ethernet use.
fn crc32(bytes: &[u8]) -> u32 {
    atomos_crc::IEEE.checksum(bytes)
}

/// Why a disk's table is not one atomos edits ([`read`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// No GPT where one begins.
    #[error("the disk has no GUID partition table at its second sector")]
    Unpartitioned,
    /// A header or an entry array whose checksum does not hold.
    #[error("the partition table's {what} fails its checksum")]
    Checksum {
        /// Which: the header, or the entry array.
        what: &'static str,
    },
    /// A table laid out as no common tool lays one out.
    #[error(
        "the partition table is laid out as no common tool lays one out -- {why} -- and atomos \
         edits only the usual one, rather than one it might misread"
    )]
    Unusual {
        /// What is unusual about it.
        why: &'static str,
    },
    /// An entry whose partition is none a disk can hold: outside the
    /// table's usable sectors, ending before it begins, or on another's
    /// sectors.
    #[error("the partition table's entry {number} is no partition a disk can hold")]
    Partition {
        /// Its number, as the kernel numbers a partition.
        number: u32,
        /// What is wrong with it.
        #[source]
        error: Error,
    },
}

/// A disk's table as it was found, for partitions to be added to it beside
/// those it holds, which stay byte for byte as they were (decision 0061).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    sector: sector::Size,
    mbr: Vec<u8>,
    header: Vec<u8>,
    entries: Vec<u8>,
    held: Vec<Held>,
}

/// A partition a found table holds, as its entry says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// Its number, as the kernel numbers a partition: its entry's place in
    /// the array, counted from one.
    pub number: u32,
    /// Its type.
    pub kind: Guid,
    /// Its own identifier.
    pub guid: Guid,
    /// The sectors it holds, inside the table's usable ones.
    pub extent: Extent,
    /// Its name.
    pub name: String,
}

/// The table at the front of a disk of `sector`-byte sectors -- its first
/// [`front_bytes`]: the protective MBR, the primary header and the entry
/// array -- as every common tool writes one: 128 entries of 128 bytes from
/// the third sector, both checksums holding -- and as the UEFI
/// Specification 2.10 says a table is valid (5.3.2, 5.3.3): its usable
/// sectors between its own entries and its backup's, and every partition
/// inside them, its first no later than its last, none on another's
/// sectors. The checksums say a table is the one its tool wrote; these say
/// it is one a disk can hold, so that no extent read of it is a number past
/// the place its backup is said to be ([`Extent`]); whether that is the
/// disk's end, [`Found::written_for`] says.
///
/// # Errors
///
/// [`Malformed`], naming what is not as it should be, and an entry that is
/// no partition by its number.
pub fn read(front: &[u8], sector: sector::Size) -> Result<Found, Malformed> {
    let one = length(sector);
    let (Some(mbr), Some(bytes), Some(entries)) = (
        front.get(..one),
        front.get(one..one + HEADER as usize),
        front.get(2 * one..front_bytes(sector)),
    ) else {
        return Err(Malformed::Unpartitioned);
    };
    let header = header(bytes)?;
    if header.at != 1 || header.entries_at != 2 {
        return Err(Malformed::Unusual {
            why: "its header or its entries not where they begin",
        });
    }
    if header.count as usize != ENTRIES || header.size as usize != ENTRY {
        return Err(Malformed::Unusual {
            why: "not 128 entries of 128 bytes",
        });
    }
    header.sealing(entries)?;
    let usable = usable(sector, header.usable, header.backup)?;
    Ok(Found {
        sector,
        mbr: mbr.to_vec(),
        header: bytes.to_vec(),
        entries: entries.to_vec(),
        held: held(entries, ENTRY, usable)?,
    })
}

/// A table's primary header as [`header`] reads it: what it says of the
/// table, in the disk's own sectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// The sector it says it is in itself.
    pub at: u64,
    /// The sector its backup is in.
    pub backup: u64,
    /// The first and the last sector its partitions may lie in.
    pub usable: (u64, u64),
    /// The sector its entry array begins at.
    pub entries_at: u64,
    /// How many entries the array has.
    pub count: u32,
    /// How long each entry is, in bytes.
    pub size: u32,
    /// The entry array's checksum, as the header says it.
    pub sealed: u32,
}

/// The primary header at the front of `bytes`, its first 92, as the one
/// checked reader of a table reads it -- [`read`]'s and the image reader's;
/// PID 1 and pools find their partitions without it yet, a debt of roadmap
/// M3.80 ([`crate::esp::entries`]): its signature, its size of 92 bytes and
/// its checksum holding (the UEFI Specification 2.10, 5.3.2) -- a header
/// whose checksum fails is no header its tool wrote, and nothing it says is
/// read.
/// Where it says the entries are and how many, it is taken at its word; the
/// entries are [`Header::partitions`].
///
/// # Errors
///
/// [`Malformed::Unpartitioned`] where no header begins, and
/// [`Malformed::Checksum`] for one whose checksum or size does not hold.
pub fn header(bytes: &[u8]) -> Result<Header, Malformed> {
    let Some(header) = bytes.get(..HEADER as usize) else {
        return Err(Malformed::Unpartitioned);
    };
    if header[..8] != *SIGNATURE {
        return Err(Malformed::Unpartitioned);
    }
    let number = |at: usize| u64::from_le_bytes(header[at..at + 8].try_into().unwrap_or([0; 8]));
    let small = |at: usize| u32::from_le_bytes(header[at..at + 4].try_into().unwrap_or([0; 4]));
    let mut zeroed = header.to_vec();
    zeroed[16..20].fill(0);
    if crc32(&zeroed) != small(16) || small(12) != HEADER {
        return Err(Malformed::Checksum { what: "header" });
    }
    Ok(Header {
        at: number(24),
        backup: number(32),
        usable: (number(40), number(48)),
        entries_at: number(72),
        count: small(80),
        size: small(84),
        sealed: small(88),
    })
}

impl Header {
    /// How many bytes the entry array takes: its count times its size.
    #[must_use]
    pub fn array_length(&self) -> u64 {
        u64::from(self.count) * u64::from(self.size)
    }

    /// The partitions of `array`, the [`Header::array_length`] bytes at
    /// [`Header::entries_at`]: its checksum holding, and each partition
    /// inside the usable sectors and on none of another's, as the one check
    /// of a table's partitions holds it; an unused entry -- its type nought
    /// -- none. The name of an entry is its 72 bytes from byte 56, whatever
    /// its size.
    ///
    /// # Errors
    ///
    /// [`Malformed::Checksum`] for an array whose checksum does not hold or
    /// that is not the length the header says, [`Malformed::Unusual`] for
    /// entries shorter than 128 bytes, and [`Malformed::Partition`] for an
    /// entry that is no partition a disk can hold.
    pub fn partitions(&self, array: &[u8]) -> Result<Vec<Held>, Malformed> {
        self.sealing(array)?;
        match usize::try_from(self.size) {
            Ok(size) if size >= NAME_END => held(array, size, self.usable),
            _ => Err(Malformed::Unusual {
                why: "entries shorter than the 128 bytes an entry is",
            }),
        }
    }

    /// Whether `array` is the entry array this header was sealed over: its
    /// length the header's and its checksum the header's.
    fn sealing(&self, array: &[u8]) -> Result<(), Malformed> {
        if u64::try_from(array.len()).ok() != Some(self.array_length())
            || crc32(array) != self.sealed
        {
            return Err(Malformed::Checksum {
                what: "entry array",
            });
        }
        Ok(())
    }
}

/// The usable sectors a header says, `(first, last)`, of a table whose
/// backup header is at `backup`: refused where they begin inside its own
/// entries, end before they begin (the UEFI Specification 2.10, 5.3.2;
/// Linux's `is_gpt_valid` refuses the same), or reach into the sectors
/// right before the backup header, where every common tool writes the
/// backup's entries and [`Found::written`] writes them.
fn usable(
    sector: sector::Size,
    (first, last): (u64, u64),
    backup: u64,
) -> Result<(u64, u64), Malformed> {
    // The sectors the entries take, after the header or before the backup.
    let array = first_usable(sector) - 2;
    let unusual = |why| Err(Malformed::Unusual { why });
    if first < first_usable(sector) {
        return unusual("its partitions' sectors begin inside its own entries");
    }
    if last < first {
        return unusual("its partitions' sectors end before they begin");
    }
    if last.checked_add(array).is_none_or(|end| end >= backup) {
        return unusual("its partitions' sectors reach into its backup");
    }
    Ok((first, last))
}

/// Where an entry's name ends: 36 UTF-16 code units from byte 56 (the UEFI
/// Specification 2.10, 5.3.3), and the least an entry is long.
const NAME_END: usize = 128;

/// The partitions of `entries`, the entry array of a table whose entries are
/// `size` bytes long, at least [`NAME_END`], and whose partitions may lie in
/// `usable`, each as [`checked`] holds it: an unused entry -- its type
/// nought -- none.
fn held(entries: &[u8], size: usize, usable: (u64, u64)) -> Result<Vec<Held>, Malformed> {
    let field = |entry: &[u8], at: usize| {
        let mut bytes = [0; 8];
        bytes.copy_from_slice(&entry[at..at + 8]);
        u64::from_le_bytes(bytes)
    };
    let used: Vec<(u32, &[u8], String)> = entries
        .chunks_exact(size)
        .zip(1..)
        .filter(|(entry, _)| entry[..16] != [0; 16])
        .map(|(entry, number)| {
            let units: Vec<u16> = entry[56..NAME_END]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|unit| u16::from_le_bytes(*unit))
                .take_while(|unit| *unit != 0)
                .collect();
            (number, entry, String::from_utf16_lossy(&units))
        })
        .collect();
    let extents = checked(
        used.iter()
            .map(|(_, entry, name)| Claim::stored(name, field(entry, 32), field(entry, 40))),
        usable,
    )
    .map_err(|(index, error)| Malformed::Partition {
        number: used[index].0,
        error,
    })?;
    Ok(used
        .into_iter()
        .zip(extents)
        .map(|((number, entry, name), extent)| {
            let mut kind = [0; 16];
            kind.copy_from_slice(&entry[..16]);
            let mut guid = [0; 16];
            guid.copy_from_slice(&entry[16..32]);
            Held {
                number,
                kind: Guid(kind),
                guid: Guid(guid),
                extent,
                name,
            }
        })
        .collect())
}

impl Found {
    fn number(&self, at: usize) -> u64 {
        u64::from_le_bytes(self.header[at..at + 8].try_into().unwrap_or([0; 8]))
    }

    /// The disk's own identifier.
    #[must_use]
    pub fn guid(&self) -> Guid {
        let mut bytes = [0; 16];
        bytes.copy_from_slice(&self.header[56..72]);
        Guid(bytes)
    }

    /// The sector its backup header says it is at: the disk's last, where
    /// the table was written for the disk it is on.
    #[must_use]
    pub fn backup(&self) -> u64 {
        self.number(32)
    }

    /// Whether it was written for a disk of `sectors`: its backup header in
    /// the disk's last sector. The backup's place is a number of the
    /// table's own, any a header may hold: compared with the disk's, never
    /// counted from.
    #[must_use]
    pub fn written_for(&self, sectors: u64) -> bool {
        sectors.checked_sub(1) == Some(self.backup())
    }

    /// The first sector a partition may begin on, as its header says: past
    /// its own entries.
    #[must_use]
    pub fn first_usable(&self) -> u64 {
        self.number(40)
    }

    /// The last sector a partition may end on, as its header says: before
    /// its backup's entries.
    #[must_use]
    pub fn last_usable(&self) -> u64 {
        self.number(48)
    }

    /// The sectors a partition may use, as its header says: from
    /// [`Self::first_usable`] to [`Self::last_usable`], both included.
    #[must_use]
    pub fn usable(&self) -> std::ops::RangeInclusive<u64> {
        self.first_usable()..=self.last_usable()
    }

    /// Every partition it holds, in the order of its entries.
    #[must_use]
    pub fn held(&self) -> Vec<Held> {
        self.held.clone()
    }

    /// The size of the sectors it was read in, and counts in.
    #[must_use]
    pub fn sector(&self) -> sector::Size {
        self.sector
    }

    /// Whether the backup at the disk's end, its last
    /// [`Written::reserved_at_the_end`] sectors, is this table's: the same
    /// entries, and a header that says so.
    #[must_use]
    pub fn backed_by(&self, back: &[u8]) -> bool {
        back.len() == front_bytes(self.sector) - length(self.sector)
            && back[..ARRAY] == self.entries
            && back[ARRAY..ARRAY + HEADER as usize]
                == self.backup_header(&self.entries)[..HEADER as usize]
    }

    /// The table with `added` in its first free entries, every entry it held
    /// as it was: the front of the disk and its end, to be written in place
    /// of what [`read`] was given and the backup that [`Found::backed_by`].
    ///
    /// # Errors
    ///
    /// [`Error`]: a partition outside what the table may use, on a sector
    /// another holds, a name too long, or no free entry left.
    pub fn with(&self, added: &[Partition]) -> Result<Written, Error> {
        let asked = self.held.len() + added.len();
        if asked > ENTRIES {
            return Err(Error::TooMany { asked });
        }
        // The one check, over what it holds and what is added together:
        // what it holds passed it when it was read, so a refusal is the
        // added partitions'.
        let held = self.held.iter().map(|held| Claim {
            name: &held.name,
            first: held.extent.first,
            last: Ok(held.extent.last),
        });
        let extents = checked(
            held.chain(added.iter().map(Claim::counted)),
            (self.first_usable(), self.last_usable()),
        )
        .map_err(|(_, error)| error)?;
        let written = entry_array(added, &extents[self.held.len()..])?;
        let mut entries = self.entries.clone();
        let free = entries
            .as_chunks_mut::<ENTRY>()
            .0
            .iter_mut()
            .filter(|entry| entry[..16] == [0; 16]);
        for (entry, new) in free.zip(written.as_chunks::<ENTRY>().0) {
            entry.copy_from_slice(new);
        }
        Ok(self.written_over(&entries))
    }

    /// The table as it is written: the front of the disk and its end.
    #[must_use]
    pub fn written(&self) -> Written {
        self.written_over(&self.entries)
    }

    /// The table over `entries`, its own or with partitions added: the
    /// front of the disk and its end.
    fn written_over(&self, entries: &[u8]) -> Written {
        let mut front = self.mbr.clone();
        front.extend_from_slice(&self.primary_header(entries));
        front.extend_from_slice(entries);
        let mut back = entries.to_vec();
        back.extend_from_slice(&self.backup_header(entries));
        Written { front, back }
    }

    /// The primary header, over `entries`.
    fn primary_header(&self, entries: &[u8]) -> Vec<u8> {
        let mut sector = vec![0u8; length(self.sector)];
        sector[..HEADER as usize].copy_from_slice(&self.header);
        sealed(sector, entries)
    }

    /// The backup header, over `entries`: the primary with where it is and
    /// where the other is swapped, and its entries just before it.
    fn backup_header(&self, entries: &[u8]) -> Vec<u8> {
        let mut sector = vec![0u8; length(self.sector)];
        sector[..HEADER as usize].copy_from_slice(&self.header);
        let at = self.backup();
        sector[24..32].copy_from_slice(&at.to_le_bytes());
        sector[32..40].copy_from_slice(&1u64.to_le_bytes());
        // Past the usable sectors and the entries after them ([`usable`]
        // refused any other table): a sector of the disk.
        let array = at - (first_usable(self.sector) - 2);
        sector[72..80].copy_from_slice(&array.to_le_bytes());
        sealed(sector, entries)
    }
}

/// A header with both its checksums taken anew: the entries', then its own.
fn sealed(mut sector: Vec<u8>, entries: &[u8]) -> Vec<u8> {
    sector[88..92].copy_from_slice(&crc32(entries).to_le_bytes());
    sector[16..20].fill(0);
    let crc = crc32(&sector[..HEADER as usize]);
    sector[16..20].copy_from_slice(&crc.to_le_bytes());
    sector
}

#[cfg(test)]
mod tests {
    use atomos_uuid::Uuid;

    use super::{Guid, Kind, crc32};

    #[test]
    fn the_published_check_value_is_what_this_crc_produces() {
        // The one number every CRC-32 implementation is measured against.
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        // And the two ends of the range, which catch an implementation that
        // forgot to invert.
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(&[0u8; 4]), 0x2144_DF1C);
    }

    #[test]
    fn the_esp_type_guid_is_the_bytes_a_real_disk_has() {
        // The trap this test exists for: the first three groups are stored
        // little-endian. A table with them the other way round is well-formed
        // and identifies every partition as something nothing mounts.
        assert_eq!(
            Kind::EfiSystem.guid().bytes(),
            [
                0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E,
                0xC9, 0x3B
            ]
        );
    }

    /// Verifies: REQ-BOOT-164. Technique: known answer. Oracle: specification
    /// (UEFI 2.10 §5.3.3; the Discoverable Partitions Specification).
    /// Each type GUID is the one its specification writes, read by the one
    /// UUID's reader, and stores as that UUID.
    #[test]
    fn each_type_guid_is_the_one_its_specification_writes() {
        for (kind, written) in [
            (Kind::EfiSystem, "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"),
            (Kind::PoolMember, "A9BFC33B-A71F-4296-B2BF-445DBABB14DC"),
            (Kind::Root, "4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709"),
            (Kind::RootVerity, "2C7357ED-EBD2-46D9-AEC1-23D437EC2BF5"),
            (Kind::LinuxData, "0FC63DAF-8483-4772-8E79-3D69D8477DE4"),
        ] {
            let uuid = Uuid::read(written).expect("a UUID");
            assert_eq!(kind.guid(), Guid::of(uuid), "{kind:?}");
            assert_eq!(kind.guid().uuid(), uuid);
            assert_eq!(kind.guid().written(), written.to_ascii_lowercase());
            assert_eq!(Guid::from_uuid(uuid.bytes()), kind.guid());
        }
    }

    #[test]
    fn derived_bytes_become_a_well_formed_guid() {
        // Read the way the written form is read: the third group is bytes 7
        // and 6, in that order, and its first digit is the version.
        let guid = Guid::from_bytes([0xFF; 16]);
        let third = u16::from_le_bytes([guid.bytes()[6], guid.bytes()[7]]);
        assert_eq!(third >> 12, 4, "version four: {third:04X}");
        assert_eq!(guid.bytes()[8] & 0xC0, 0x80, "variant one");

        // And the reading agrees with a GUID written down by somebody else:
        // the ESP's type is version one.
        let esp = Kind::EfiSystem.guid();
        assert_eq!(
            u16::from_le_bytes([esp.bytes()[6], esp.bytes()[7]]) >> 12,
            1
        );
    }
}
