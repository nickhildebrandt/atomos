// SPDX-License-Identifier: Apache-2.0

//! The logical sector a disk is addressed in, which every address its GUID
//! partition table holds and every count its ESP's FAT keeps is a number of
//! ([decision 0133](../../../docs/decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md)).
//!
//! A disk answers in one of two sizes. Most answer in 512 bytes -- those
//! whose sectors are 512 bytes, and those of 4096-byte physical sectors that
//! emulate 512 (512e) -- and a disk of native 4096-byte sectors (4Kn) in
//! 4096. A table laid out in the one size is no table on a disk of the
//! other: firmware and the kernel look for its header in the second logical
//! sector, at byte 512 or byte 4096, and a FAT whose sectors are not the
//! disk's is a filesystem no reader mounts. So a disk is laid out in its
//! own size, the one the kernel says of it (`BLKSSZGET`), by one path whose
//! only parameter that is: 512 is the other value, never a default it falls
//! back to.
//!
//! What a build writes into the slots -- the system image and its verity
//! partition -- is aligned to 4096 bytes, and so holds on a disk of either
//! size; only the table and the ESP are laid out per disk.

/// The size of a disk's logical sector: what its partition table counts in,
/// and what the FAT on its ESP calls a sector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Size {
    /// 512 bytes: a disk of 512-byte sectors, one of 4096-byte physical
    /// sectors that answers in 512 (512e), and every hypervisor's virtual
    /// disk unless told otherwise.
    Bytes512,
    /// 4096 bytes: a disk of native 4096-byte sectors (4Kn, Advanced Format).
    Bytes4096,
}

/// A logical sector of a size no disk atomos lays out answers in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "a disk of {bytes}-byte logical sectors: atomos lays a disk out in sectors of 512 bytes or \
     of 4096, the two sizes a disk that boots answers in, and the FAT of an EFI System \
     Partition holds no sector larger than 4096"
)]
pub struct Unsupported {
    /// The size asked for, in bytes.
    pub bytes: u64,
}

impl Size {
    /// Both sizes, the smaller first.
    pub const ALL: [Self; 2] = [Self::Bytes512, Self::Bytes4096];

    /// How many bytes a sector of this size holds.
    #[must_use]
    pub const fn bytes(self) -> u64 {
        match self {
            Self::Bytes512 => 512,
            Self::Bytes4096 => 4096,
        }
    }

    /// The same, as a device's logical block is said in 32 bits: what the
    /// kernel answers `BLKSSZGET` with, and what QEMU's `logical_block_size`
    /// presents a virtual disk in.
    #[must_use]
    pub const fn block(self) -> u32 {
        match self {
            Self::Bytes512 => 512,
            Self::Bytes4096 => 4096,
        }
    }

    /// The sector of the FAT of an EFI System Partition laid out in it: the
    /// disk's own (`atomos_fat::write`).
    #[must_use]
    pub fn fat(self) -> atomos_fat::boot::Sector {
        match self {
            Self::Bytes512 => atomos_fat::boot::Sector::Bytes512,
            Self::Bytes4096 => atomos_fat::boot::Sector::Bytes4096,
        }
    }
}

impl TryFrom<u64> for Size {
    type Error = Unsupported;

    /// The size of `bytes`, as the kernel says a disk's logical block size.
    fn try_from(bytes: u64) -> Result<Self, Self::Error> {
        Self::ALL
            .into_iter()
            .find(|size| size.bytes() == bytes)
            .ok_or(Unsupported { bytes })
    }
}

/// What it is, as a person names it: `4096-byte`.
impl std::fmt::Display for Size {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}-byte", self.bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::{Size, Unsupported};

    /// Verifies: REQ-UPDATE-16. Technique: partition, boundary. Oracle: specification (512 and
    /// 4096 bytes alone).
    #[test]
    fn a_size_is_one_of_the_two_a_disk_answers_in_and_no_other() {
        assert_eq!(Size::try_from(512), Ok(Size::Bytes512));
        assert_eq!(Size::try_from(4096), Ok(Size::Bytes4096));
        for bytes in [0, 1, 256, 520, 1024, 2048, 8192, u64::MAX] {
            assert_eq!(Size::try_from(bytes), Err(Unsupported { bytes }));
        }
        let said = Unsupported { bytes: 8192 }.to_string();
        assert!(
            said.starts_with("a disk of 8192-byte logical sectors"),
            "{said}"
        );
    }

    /// Verifies: REQ-UPDATE-16. Technique: exhaustive. Oracle: relation (a round trip).
    #[test]
    fn a_size_says_its_bytes_and_reads_back_from_them() {
        for size in Size::ALL {
            assert_eq!(Size::try_from(size.bytes()), Ok(size));
            assert_eq!(u64::from(size.block()), size.bytes());
            assert_eq!(u64::from(size.fat().bytes()), size.bytes());
        }
        assert_eq!(Size::Bytes4096.to_string(), "4096-byte");
        assert_eq!(Size::Bytes512.to_string(), "512-byte");
    }
}
