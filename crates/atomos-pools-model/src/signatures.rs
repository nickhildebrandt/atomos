// SPDX-License-Identifier: Apache-2.0

//! What else a member may hold, by its signature: the magic of a file
//! system, an encrypted volume, a RAID member, a swap area or a partition
//! table, where each format writes it -- a table of atomos's own, which
//! knows nothing of ZFS's labels and is asked of every member that is not a
//! pool, so that a member that holds one of these is never cleared and
//! never taken, whatever its labels' places say.
//!
//! The places and magics are libblkid's, util-linux's prober, as its
//! sources give them (`libblkid/src/superblocks/` and
//! `libblkid/src/partitions/`, util-linux 2.41): `ext.c`, `xfs.c`,
//! `btrfs.c`, `luks.c`, `swap.c`, `linux_raid.c`, `lvm.c`, `bcache.c`,
//! `vdo.c`, `ntfs.c`, `exfat.c`, `vfat.c`, `iso9660.c`, `squashfs.c`,
//! `erofs.c`, `f2fs.c`, `gpt.c` and `dos.c`. Where libblkid checks more
//! than a magic -- a superblock's own checksum, a table's entries -- this
//! table takes the magic alone: it errs towards finding something, which
//! leaves a member alone.

use std::io::{Read, Seek, SeekFrom};

/// Where on a device of the given size a part of a signature is: nothing
/// where the device is too small to have the place.
type Place = fn(u64) -> Option<u64>;

/// A format, and the parts of its signature: each the bytes at a place, all
/// of them there.
struct Signature {
    /// What the format is called where a member is refused for it.
    format: &'static str,
    /// The magic bytes, each at its place.
    parts: &'static [(Place, &'static [u8])],
}

/// The same place on every device that reaches it.
const fn at<const OFFSET: u64>(bytes: u64) -> Option<u64> {
    if OFFSET < bytes { Some(OFFSET) } else { None }
}

/// md's 0.90 superblock: in the last 64 KiB of the device that begin at a
/// multiple of 64 KiB (`MD_RESERVED_BYTES`).
fn md_0_90(bytes: u64) -> Option<u64> {
    (bytes & !0xFFFF).checked_sub(0x1_0000)
}

/// md's 1.0 superblock: 8 KiB before the end, taken down to 4 KiB.
fn md_1_0(bytes: u64) -> Option<u64> {
    bytes.checked_sub(8 << 10).map(|at| at & !0xFFF)
}

/// md's magic, `MD_SB_MAGIC`, in the byte order every version but 0.90
/// writes it, and 0.90 on a little-endian machine.
const MD: &[u8] = &[0xfc, 0x4e, 0x2b, 0xa9];

/// The magic of LUKS2's second header, at each place it may be.
const SKUL: &[u8] = b"SKUL\xba\xbe";

/// A swap area's two signatures, ten bytes before the end of its first page.
const SWAPSPACE2: &[u8] = b"SWAPSPACE2";
const SWAP_SPACE: &[u8] = b"SWAP-SPACE";

/// LVM2's label, `LABELONE`, and its type, `LVM2 001`, 24 bytes on.
const LABELONE: &[u8] = b"LABELONE";
const LVM2: &[u8] = b"LVM2 001";

/// Every format, in the order it is looked for: a boot sector's own before
/// the bare table it shares its last two bytes with.
const SIGNATURES: &[Signature] = &[
    Signature {
        format: "an ext2, ext3 or ext4 file system",
        parts: &[(at::<1080>, &[0x53, 0xef])],
    },
    Signature {
        format: "an XFS file system",
        parts: &[(at::<0>, b"XFSB")],
    },
    Signature {
        format: "a Btrfs file system",
        parts: &[(at::<65_600>, b"_BHRfS_M")],
    },
    Signature {
        format: "a LUKS volume",
        parts: &[(at::<0>, b"LUKS\xba\xbe")],
    },
    Signature {
        format: "a LUKS2 volume's second header",
        parts: &[(at::<0x4000>, SKUL)],
    },
    Signature {
        format: "a LUKS2 volume's second header",
        parts: &[(at::<0x8000>, SKUL)],
    },
    Signature {
        format: "a LUKS2 volume's second header",
        parts: &[(at::<0x1_0000>, SKUL)],
    },
    Signature {
        format: "a LUKS2 volume's second header",
        parts: &[(at::<0x2_0000>, SKUL)],
    },
    Signature {
        format: "a LUKS2 volume's second header",
        parts: &[(at::<0x4_0000>, SKUL)],
    },
    Signature {
        format: "a LUKS2 volume's second header",
        parts: &[(at::<0x8_0000>, SKUL)],
    },
    Signature {
        format: "a LUKS2 volume's second header",
        parts: &[(at::<0x10_0000>, SKUL)],
    },
    Signature {
        format: "a LUKS2 volume's second header",
        parts: &[(at::<0x20_0000>, SKUL)],
    },
    Signature {
        format: "a LUKS2 volume's second header",
        parts: &[(at::<0x40_0000>, SKUL)],
    },
    Signature {
        format: "a Linux swap area (4 KiB pages)",
        parts: &[(at::<4086>, SWAPSPACE2)],
    },
    Signature {
        format: "a Linux swap area (4 KiB pages)",
        parts: &[(at::<4086>, SWAP_SPACE)],
    },
    Signature {
        format: "a Linux swap area (8 KiB pages)",
        parts: &[(at::<8182>, SWAPSPACE2)],
    },
    Signature {
        format: "a Linux swap area (16 KiB pages)",
        parts: &[(at::<16_374>, SWAPSPACE2)],
    },
    Signature {
        format: "a Linux swap area (32 KiB pages)",
        parts: &[(at::<32_758>, SWAPSPACE2)],
    },
    Signature {
        format: "a Linux swap area (64 KiB pages)",
        parts: &[(at::<65_526>, SWAPSPACE2)],
    },
    Signature {
        format: "a Linux swap area (64 KiB pages)",
        parts: &[(at::<65_526>, SWAP_SPACE)],
    },
    Signature {
        format: "a Linux RAID member (md 0.90)",
        parts: &[(md_0_90, MD)],
    },
    Signature {
        format: "a Linux RAID member (md 0.90)",
        parts: &[(md_0_90, &[0xa9, 0x2b, 0x4e, 0xfc])],
    },
    Signature {
        format: "a Linux RAID member (md 1.0)",
        parts: &[(md_1_0, MD)],
    },
    Signature {
        format: "a Linux RAID member (md 1.1)",
        parts: &[(at::<0>, MD)],
    },
    Signature {
        format: "a Linux RAID member (md 1.2)",
        parts: &[(at::<4096>, MD)],
    },
    Signature {
        format: "an LVM2 physical volume",
        parts: &[(at::<0>, LABELONE), (at::<24>, LVM2)],
    },
    Signature {
        format: "an LVM2 physical volume",
        parts: &[(at::<512>, LABELONE), (at::<536>, LVM2)],
    },
    Signature {
        format: "an LVM2 physical volume",
        parts: &[(at::<1024>, LABELONE), (at::<1048>, LVM2)],
    },
    Signature {
        format: "an LVM2 physical volume",
        parts: &[(at::<1536>, LABELONE), (at::<1560>, LVM2)],
    },
    Signature {
        format: "a bcache device",
        parts: &[(
            at::<4120>,
            &[
                0xc6, 0x85, 0x73, 0xf6, 0x4e, 0x1a, 0x45, 0xca, 0x82, 0x65, 0xf5, 0x7f, 0x48, 0xba,
                0x6d, 0x81,
            ],
        )],
    },
    Signature {
        format: "a VDO volume",
        parts: &[(at::<0>, b"dmvdo001")],
    },
    Signature {
        format: "an NTFS file system",
        parts: &[(at::<3>, b"NTFS    ")],
    },
    Signature {
        format: "an exFAT file system",
        parts: &[(at::<3>, b"EXFAT   ")],
    },
    Signature {
        format: "a FAT file system",
        parts: &[(at::<0x52>, b"MSWIN")],
    },
    Signature {
        format: "a FAT file system",
        parts: &[(at::<0x52>, b"FAT32   ")],
    },
    Signature {
        format: "a FAT file system",
        parts: &[(at::<0x36>, b"MSDOS")],
    },
    Signature {
        format: "a FAT file system",
        parts: &[(at::<0x36>, b"FAT")],
    },
    Signature {
        format: "an ISO 9660 file system",
        parts: &[(at::<32_769>, b"CD001")],
    },
    Signature {
        format: "a squashfs file system",
        parts: &[(at::<0>, b"hsqs")],
    },
    Signature {
        format: "a squashfs file system",
        parts: &[(at::<0>, b"sqsh")],
    },
    Signature {
        format: "an EROFS file system",
        parts: &[(at::<1024>, &[0xe2, 0xe1, 0xf5, 0xe0])],
    },
    Signature {
        format: "an F2FS file system",
        parts: &[(at::<1024>, &[0x10, 0x20, 0xf5, 0xf2])],
    },
    Signature {
        format: "a GPT",
        parts: &[(at::<512>, b"EFI PART")],
    },
    Signature {
        format: "a GPT",
        parts: &[(at::<4096>, b"EFI PART")],
    },
    Signature {
        format: "an MBR",
        parts: &[(at::<510>, &[0x55, 0xaa])],
    },
];

/// Whether every part of `signature` is on `device`, of `bytes`.
fn holds(
    device: &mut (impl Read + Seek),
    bytes: u64,
    signature: &Signature,
) -> Result<bool, std::io::Error> {
    for (place, magic) in signature.parts {
        let length = u64::try_from(magic.len()).unwrap_or(u64::MAX);
        let Some(at) = place(bytes).filter(|at| at.saturating_add(length) <= bytes) else {
            return Ok(false);
        };
        device.seek(SeekFrom::Start(at))?;
        let mut there = vec![0u8; magic.len()];
        device.read_exact(&mut there)?;
        if there != *magic {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The first format whose signature is on `device`, `bytes` long: nothing
/// where none is.
///
/// # Errors
///
/// What the device says where it cannot be read as far as `bytes`.
pub fn on(
    device: &mut (impl Read + Seek),
    bytes: u64,
) -> Result<Option<&'static str>, std::io::Error> {
    for signature in SIGNATURES {
        if holds(device, bytes, signature)? {
            return Ok(Some(signature.format));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::{SIGNATURES, md_0_90, md_1_0, on};

    /// A device of the tests' size: past a whole number of ZFS labels, as a
    /// partition may be.
    const BYTES: u64 = (8 << 20) + (100 << 10);

    /// What is found on a device of `bytes` noughts with `parts` written.
    fn found(bytes: u64, parts: &[(u64, &[u8])]) -> Option<&'static str> {
        let mut device = vec![0u8; usize::try_from(bytes).expect("small")];
        for (at, magic) in parts {
            let at = usize::try_from(*at).expect("small");
            device[at..at + magic.len()].copy_from_slice(magic);
        }
        on(&mut Cursor::new(device), bytes).expect("read")
    }

    #[test]
    fn every_signature_is_found_on_its_own_by_its_format() {
        for signature in SIGNATURES {
            let parts: Vec<(u64, &[u8])> = signature
                .parts
                .iter()
                .map(|(place, magic)| (place(BYTES).expect("room"), *magic))
                .collect();
            assert_eq!(found(BYTES, &parts), Some(signature.format), "{parts:?}");
        }
        // Each the one its sources name.
        let mut formats: Vec<&str> = SIGNATURES.iter().map(|one| one.format).collect();
        formats.dedup();
        assert_eq!(
            formats,
            [
                "an ext2, ext3 or ext4 file system",
                "an XFS file system",
                "a Btrfs file system",
                "a LUKS volume",
                "a LUKS2 volume's second header",
                "a Linux swap area (4 KiB pages)",
                "a Linux swap area (8 KiB pages)",
                "a Linux swap area (16 KiB pages)",
                "a Linux swap area (32 KiB pages)",
                "a Linux swap area (64 KiB pages)",
                "a Linux RAID member (md 0.90)",
                "a Linux RAID member (md 1.0)",
                "a Linux RAID member (md 1.1)",
                "a Linux RAID member (md 1.2)",
                "an LVM2 physical volume",
                "a bcache device",
                "a VDO volume",
                "an NTFS file system",
                "an exFAT file system",
                "a FAT file system",
                "an ISO 9660 file system",
                "a squashfs file system",
                "an EROFS file system",
                "an F2FS file system",
                "a GPT",
                "an MBR",
            ]
        );
    }

    #[test]
    fn a_signature_is_where_its_format_writes_it_and_whole() {
        assert_eq!(found(BYTES, &[]), None);
        // md's superblocks at the end, as the kernel lays them.
        assert_eq!(md_0_90(BYTES), Some(8 << 20));
        assert_eq!(md_1_0(BYTES), Some(BYTES - (8 << 10)));
        assert_eq!(md_1_0((8 << 20) + 1000), Some((8 << 20) - (8 << 10)));
        assert_eq!((md_0_90(1000), md_1_0(1000)), (None, None));
        // A FAT boot sector says so before the table its last bytes are.
        assert_eq!(
            found(BYTES, &[(0x36, b"FAT16   "), (510, &[0x55, 0xaa])]),
            Some("a FAT file system")
        );
        // LVM2's label without its type, and a magic one byte off: nothing.
        assert_eq!(found(BYTES, &[(512, b"LABELONE")]), None);
        assert_eq!(found(BYTES, &[(1081, &[0x53, 0xef])]), None);
        // A device too small for a place has nothing there.
        assert_eq!(found(1000, &[(510, &[0x55, 0xaa])]), Some("an MBR"));
        assert_eq!(found(512, &[(510, &[0x55, 0xaa])]), Some("an MBR"));
        assert_eq!(found(511, &[]), None);
        // A device shorter than it says is said.
        assert!(on(&mut Cursor::new(vec![0u8; 100]), BYTES).is_err());
    }
}
