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
//! (`atomos_engine::disks`), a pool member's is the installer's or the
//! build's list's (Q-370, decision 0141). This crate's job is the bytes.
//!
//! ## The mixed endianness, which is the one real trap
//!
//! A GUID is printed as `C12A7328-F81F-11D2-BA4B-00A0C93EC93B` and stored with
//! its **first three groups little-endian** and the last two as written. A table
//! whose type GUIDs are byte-reversed looks perfectly well-formed and identifies
//! every partition as something else, so the conversion happens in exactly one
//! place (`Guid::from_written`) and the tests check it against the bytes a real
//! ESP has on disk.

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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Guid([u8; 16]);

impl Guid {
    /// The sixteen bytes as they are stored.
    #[must_use]
    pub fn bytes(self) -> [u8; 16] {
        self.0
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

    /// From sixteen bytes as another's table or a boot entry stored them,
    /// kept as they are: what was read, written back unchanged.
    #[must_use]
    pub(crate) const fn stored(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// The usual written form, in lower case as the kernel and `blkid` say a
    /// partition's -- `c12a7328-f81f-11d2-ba4b-00a0c93ec93b`: the first three
    /// groups stored little-endian, the last two as written.
    #[must_use]
    pub fn written(self) -> String {
        let group = |range: std::ops::Range<usize>, reversed: bool| {
            let mut bytes = self.0[range].to_vec();
            if reversed {
                bytes.reverse();
            }
            hex::encode(bytes)
        };
        format!(
            "{}-{}-{}-{}-{}",
            group(0..4, true),
            group(4..6, true),
            group(6..8, true),
            group(8..10, false),
            group(10..16, false)
        )
    }

    /// From a UUID's sixteen bytes in the order it is written, as they are and
    /// with no bit set: the first three groups reversed into the order a
    /// table stores them. What a partition whose UUID the Discoverable
    /// Partitions Specification derives from a root hash carries, so that
    /// `blkid` says the UUID the hash names.
    #[must_use]
    pub fn from_uuid(written: [u8; 16]) -> Self {
        let mut bytes = written;
        bytes[..4].reverse();
        bytes[4..6].reverse();
        bytes[6..8].reverse();
        Self(bytes)
    }

    /// From the usual written form, `C12A7328-F81F-11D2-BA4B-00A0C93EC93B`.
    ///
    /// The three little-endian groups are reversed here, in one place, because a
    /// table with byte-reversed type GUIDs is well-formed and wrong.
    ///
    /// # Panics
    ///
    /// Never for the constants in this module, which are the only callers a build
    /// has; a malformed literal is a mistake in this file and the panic names it.
    #[must_use]
    pub(crate) fn from_written(text: &str) -> Self {
        let groups: Vec<&str> = text.split('-').collect();
        assert_eq!(groups.len(), 5, "a GUID has five groups: {text:?}");
        let mut bytes = [0u8; 16];
        let mut at = 0;

        for (index, group) in groups.iter().enumerate() {
            let mut raw = Vec::with_capacity(group.len() / 2);
            let digits: Vec<char> = group.chars().collect();
            assert!(
                digits.len().is_multiple_of(2),
                "a GUID group has an even number of digits: {group:?}"
            );
            for pair in digits.chunks(2) {
                let text: String = pair.iter().collect();
                raw.push(
                    u8::from_str_radix(&text, 16)
                        .unwrap_or_else(|_| panic!("{text:?} is not hexadecimal")),
                );
            }
            // The first three groups are stored little-endian; the last two as
            // written.
            if index < 3 {
                raw.reverse();
            }
            bytes[at..at + raw.len()].copy_from_slice(&raw);
            at += raw.len();
        }
        assert_eq!(at, 16, "a GUID is sixteen bytes: {text:?}");
        Self(bytes)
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
    /// pool's and the member's number, [`crate::disk::member`]. The machine
    /// creates the pool only on partitions of this type, and only where
    /// they are empty (`atomos_pools`).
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
    /// The type GUID, as the specification writes it.
    #[must_use]
    pub fn guid(self) -> Guid {
        match self {
            Self::EfiSystem => Guid::from_written("C12A7328-F81F-11D2-BA4B-00A0C93EC93B"),
            Self::PoolMember => Guid::from_written("A9BFC33B-A71F-4296-B2BF-445DBABB14DC"),
            Self::Root => Guid::from_written("4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709"),
            Self::RootVerity => Guid::from_written("2C7357ED-EBD2-46D9-AEC1-23D437EC2BF5"),
            Self::LinuxData => Guid::from_written("0FC63DAF-8483-4772-8E79-3D69D8477DE4"),
        }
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

/// Why a table could not be written.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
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

    /// A partition before the first usable sector, or of no size.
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
    checked(table, first_usable(sector), last_usable)?;

    let entries = entry_array(&table.partitions)?;
    let entries_crc = crc32(&entries);

    // LBA 2 for the primary, and the array's own length back from the backup
    // header for the other copy.
    let backup_array = last - Written::reserved_at_the_end(sector) + 1;
    let primary = header(
        table,
        &Layout {
            self_lba: 1,
            other_lba: last,
            entries_lba: 2,
            last_usable,
            entries_crc,
        },
    );
    let backup = header(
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

/// Every reason a table would be well-formed and wrong, of a table whose
/// partitions may lie from `first_usable` to `last_usable`.
fn checked(table: &Table, first_usable: u64, last_usable: u64) -> Result<(), Error> {
    let mut placed: Vec<(u64, u64, &str)> = Vec::with_capacity(table.partitions.len());

    for partition in &table.partitions {
        if partition.sectors == 0 {
            return Err(Error::Impossible {
                name: partition.name.clone(),
                why: "has no sectors, and a partition of no size is one nothing can be put in",
            });
        }
        if partition.first < first_usable {
            return Err(Error::Impossible {
                name: partition.name.clone(),
                why: "starts inside the partition table itself",
            });
        }
        let last = partition.first + partition.sectors - 1;
        if last > last_usable {
            return Err(Error::OutOfRange {
                name: partition.name.clone(),
                first: partition.first,
                last,
                usable: last_usable,
            });
        }
        for (first, ends, name) in &placed {
            if partition.first <= *ends && last >= *first {
                return Err(Error::Overlap {
                    first: (*name).to_owned(),
                    second: partition.name.clone(),
                });
            }
        }
        placed.push((partition.first, last, &partition.name));
    }
    Ok(())
}

/// One header, ninety-two bytes of meaning in a sector of zeroes.
fn header(table: &Table, layout: &Layout) -> Vec<u8> {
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

/// The entry array: one entry per partition, then zeroes to the end.
fn entry_array(partitions: &[Partition]) -> Result<Vec<u8>, Error> {
    let mut array = vec![0u8; ARRAY];

    for (index, partition) in partitions.iter().enumerate() {
        let at = index * ENTRY;
        let entry = &mut array[at..at + ENTRY];
        entry[0..16].copy_from_slice(&partition.kind.guid().bytes());
        entry[16..32].copy_from_slice(&partition.guid.bytes());
        entry[32..40].copy_from_slice(&partition.first.to_le_bytes());
        let last = partition.first + partition.sectors - 1;
        entry[40..48].copy_from_slice(&last.to_le_bytes());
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

/// CRC-32 as every part of a GPT wants it: the reflected IEEE polynomial, which
/// is the one `zlib` and Ethernet use.
///
/// Written here rather than depended on: it is one table and one loop, the
/// standard has a published check value that the tests assert, and the
/// alternative is a dependency in a crate whose whole point is that it writes
/// bytes and nothing else (§4).
fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            // The reflected polynomial, 0xEDB88320: shifted down rather than up,
            // which is what "reflected" means and the thing to get wrong.
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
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
}

/// A disk's table as it was found, for partitions to be added to it beside
/// those it holds, which stay byte for byte as they were (decision 0061).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    sector: sector::Size,
    mbr: Vec<u8>,
    header: Vec<u8>,
    entries: Vec<u8>,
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
    /// Its first sector.
    pub first: u64,
    /// How many sectors it holds.
    pub sectors: u64,
    /// Its name.
    pub name: String,
}

/// The table at the front of a disk of `sector`-byte sectors -- its first
/// [`front_bytes`]: the protective MBR, the primary header and the entry
/// array -- as every common tool writes one: 128 entries of 128 bytes from
/// the third sector, both checksums holding.
///
/// # Errors
///
/// [`Malformed`], naming what is not as it should be.
pub fn read(front: &[u8], sector: sector::Size) -> Result<Found, Malformed> {
    let one = length(sector);
    let (Some(mbr), Some(header), Some(entries)) = (
        front.get(..one),
        front.get(one..one + HEADER as usize),
        front.get(2 * one..front_bytes(sector)),
    ) else {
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
    if number(24) != 1 || number(72) != 2 {
        return Err(Malformed::Unusual {
            why: "its header or its entries not where they begin",
        });
    }
    if small(80) as usize != ENTRIES || small(84) as usize != ENTRY {
        return Err(Malformed::Unusual {
            why: "not 128 entries of 128 bytes",
        });
    }
    if crc32(entries) != small(88) {
        return Err(Malformed::Checksum {
            what: "entry array",
        });
    }
    Ok(Found {
        sector,
        mbr: mbr.to_vec(),
        header: header.to_vec(),
        entries: entries.to_vec(),
    })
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

    /// The last sector a partition may end on.
    #[must_use]
    pub fn last_usable(&self) -> u64 {
        self.number(48)
    }

    /// Every partition it holds, in the order of its entries.
    #[must_use]
    pub fn held(&self) -> Vec<Held> {
        self.entries
            .as_chunks::<ENTRY>()
            .0
            .iter()
            .zip(1..)
            .filter(|(entry, _)| entry[..16] != [0; 16])
            .map(|(entry, number)| {
                let field =
                    |at: usize| u64::from_le_bytes(entry[at..at + 8].try_into().unwrap_or([0; 8]));
                let units: Vec<u16> = entry[56..]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|unit| u16::from_le_bytes(*unit))
                    .take_while(|unit| *unit != 0)
                    .collect();
                let mut kind = [0; 16];
                kind.copy_from_slice(&entry[..16]);
                let mut guid = [0; 16];
                guid.copy_from_slice(&entry[16..32]);
                Held {
                    number,
                    kind: Guid(kind),
                    guid: Guid(guid),
                    first: field(32),
                    sectors: (field(40) + 1).saturating_sub(field(32)),
                    name: String::from_utf16_lossy(&units),
                }
            })
            .collect()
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
        let held = self.held();
        let mut all: Vec<Partition> = held
            .iter()
            .map(|held| Partition {
                kind: Kind::EfiSystem,
                guid: held.guid,
                first: held.first,
                sectors: held.sectors,
                name: held.name.clone(),
            })
            .collect();
        all.extend(added.iter().cloned());
        if all.len() > ENTRIES {
            return Err(Error::TooMany { asked: all.len() });
        }
        checked(
            &Table {
                guid: Guid([0; 16]),
                sector: self.sector,
                sectors: 0,
                partitions: all,
            },
            first_usable(self.sector),
            self.last_usable(),
        )?;
        let written = entry_array(added)?;
        let mut entries = self.entries.clone();
        let free = entries
            .as_chunks_mut::<ENTRY>()
            .0
            .iter_mut()
            .filter(|entry| entry[..16] == [0; 16]);
        for (entry, new) in free.zip(written.as_chunks::<ENTRY>().0) {
            entry.copy_from_slice(new);
        }
        Ok(Self {
            entries,
            ..self.clone()
        }
        .written())
    }

    /// The table as it is written: the front of the disk and its end.
    #[must_use]
    pub fn written(&self) -> Written {
        let mut front = self.mbr.clone();
        front.extend_from_slice(&self.primary_header(&self.entries));
        front.extend_from_slice(&self.entries);
        let mut back = self.entries.clone();
        back.extend_from_slice(&self.backup_header(&self.entries));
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
        let array = at.saturating_sub(first_usable(self.sector) - 2);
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

    #[test]
    #[should_panic(expected = "\"G1\" is not hexadecimal")]
    fn a_guid_literal_with_a_digit_that_is_not_one_names_it() {
        // A mistake in this file's constants, said where it is.
        let _ = Guid::from_written("G12A7328-F81F-11D2-BA4B-00A0C93EC93B");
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
        let esp = Guid::from_written("C12A7328-F81F-11D2-BA4B-00A0C93EC93B");
        assert_eq!(
            u16::from_le_bytes([esp.bytes()[6], esp.bytes()[7]]) >> 12,
            1
        );
    }
}
