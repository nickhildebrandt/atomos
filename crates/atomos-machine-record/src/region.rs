// SPDX-License-Identifier: Apache-2.0

//! Where a record's two copies lie on an ESP: outside its FAT tree, so that
//! no write of the file system -- the firmware's, a transaction's, one cut
//! short -- ever reaches them, and no write of a copy reaches the tree
//! (decision 0304 §3, REQ-BOOT-247).
//!
//! Copy A lies in the volume's reserved sectors, which the FAT volume
//! reserves to [`RESERVED`] bytes: from [`FIRST`] -- past the boot sector,
//! `FSInfo` and their backups (sectors 0, 1, 6 and 7) of every logical sector
//! size, sector 64 of a disk of 4096-byte sectors -- to the end of the
//! reserved room. Copy B lies in the partition's last [`TAIL`] bytes, which
//! the volume ends before. Both are found from the partition's length alone:
//! no boot sector is read to find them, so that a volume whose boot sector
//! is lost still yields its record. The room is the FAT writer's one
//! geometry of it ([`atomos_fat::write::Room::MachineRecord`]), which
//! every ESP atomos lays keeps; these constants are its.

use std::ops::Range;

/// The bytes at a partition's start the FAT volume reserves: its reserved
/// sectors, copy A among them.
pub const RESERVED: u64 = atomos_fat::write::Room::MachineRecord.reserved() as u64;

/// The bytes at a partition's end beyond the FAT volume: copy B's room.
pub const TAIL: u64 = atomos_fat::write::Room::MachineRecord.beyond() as u64;

/// Where copy A begins: sector 64 of a disk of 4096-byte logical sectors,
/// past the boot sector, `FSInfo` and their backups of every sector size, and
/// aligned to every physical block.
pub const FIRST: u64 = 256 << 10;

/// The most bytes a copy takes: the smaller of the two rooms, copy A's.
pub const MOST: u64 = RESERVED - FIRST;

/// One of the two places of a copy on an ESP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Region {
    /// Copy A, in the volume's reserved sectors.
    Reserved,
    /// Copy B, in the partition's last [`TAIL`] bytes.
    Tail,
}

atomos_error::error! {
    /// An ESP too small to hold both copies beside a volume.
    #[error(
        "an ESP of {bytes} bytes holds no machine record: its two copies and their volume take more \
         than {least} bytes"
    )]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Small {
        /// The partition's length.
        pub bytes: u64,
        /// The least length that holds both copies apart.
        pub least: u64,
    }
}

impl Region {
    /// Both, in the order a reader reads them: A, then B.
    pub const BOTH: [Self; 2] = [Self::Reserved, Self::Tail];

    /// Its letter, as the documents and messages name a copy.
    #[must_use]
    pub const fn letter(self) -> char {
        match self {
            Self::Reserved => 'A',
            Self::Tail => 'B',
        }
    }

    /// Its bytes within a partition of `bytes`, counted from the
    /// partition's first byte: at most [`MOST`] of them.
    ///
    /// # Errors
    ///
    /// [`Small`], where the partition is not longer than the reserved room
    /// and the tail together: no volume would lie between them.
    pub fn within(self, bytes: u64) -> Result<Range<u64>, Small> {
        let least = RESERVED + TAIL;
        if bytes <= least {
            return Err(Small { bytes, least });
        }
        Ok(match self {
            Self::Reserved => FIRST..RESERVED,
            Self::Tail => bytes - TAIL..bytes - TAIL + MOST,
        })
    }
}

impl std::fmt::Display for Region {
    /// As a sentence names it: `copy A`, `copy B`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "copy {}", self.letter())
    }
}

#[cfg(test)]
mod tests {
    use super::{FIRST, MOST, RESERVED, Region, Small, TAIL};

    /// Verifies: REQ-BOOT-247. Technique: boundary. Oracle: specification
    /// (decision 0304 §3: A in the reserved sectors, B in the last 4 MiB).
    #[test]
    fn copy_a_lies_in_the_reserved_room_and_copy_b_in_the_partition_s_last_four_mebibytes() {
        let bytes = 1 << 30;
        assert_eq!(Region::Reserved.within(bytes), Ok(256 << 10..4 << 20));
        assert_eq!(
            Region::Tail.within(bytes),
            Ok((1 << 30) - (4 << 20)..(1 << 30) - (256 << 10))
        );
        // Both the same length, apart, and inside the partition.
        for region in Region::BOTH {
            let at = region.within(bytes).expect("within");
            assert_eq!(at.end - at.start, MOST);
            assert!(at.end <= bytes);
        }
        // Sector 64 of a 4Kn disk: past sector 7 of every sector size.
        assert_eq!(FIRST, 64 * 4096);
    }

    /// Verifies: REQ-BOOT-247. Technique: boundary. Oracle: specification.
    #[test]
    fn a_partition_no_longer_than_both_rooms_holds_no_record() {
        let least = RESERVED + TAIL;
        assert_eq!(
            Region::Tail.within(least),
            Err(Small {
                bytes: least,
                least
            })
        );
        assert!(Region::Reserved.within(least + 1).is_ok());
        // Copy B ends past copy A's room even at the least length.
        let tail = Region::Tail.within(least + 1).expect("within");
        assert!(tail.start > RESERVED);
        assert_eq!(
            Small { bytes: 7, least: 9 }.to_string(),
            "an ESP of 7 bytes holds no machine record: its two copies and their volume take more \
             than 9 bytes"
        );
    }

    /// Verifies: REQ-BOOT-247. Technique: partition. Oracle: specification.
    #[test]
    fn a_copy_is_named_by_its_letter() {
        assert_eq!(Region::Reserved.to_string(), "copy A");
        assert_eq!(Region::Tail.to_string(), "copy B");
    }
}
