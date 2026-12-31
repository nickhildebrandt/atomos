// SPDX-License-Identifier: Apache-2.0

//! What a disk holds before atomos Setup or `atomos install` erases it
//! (`atomos_installer::contents`, roadmap M8.50): its partition table, DOS
//! or GUID, and an ESP's FAT volume, the machine's ID and the settings on
//! it -- a disk anybody may have written anything onto (§7: every parser
//! boundary). Whatever the bytes, the reading ends in what the disk holds
//! or in the disk's own error -- never a panic -- and, with no certificates
//! to vouch for a UKI, no version is read and no disk is this machine's
//! installation, whatever its table's GUID or its settings say
//! (`atomos_installer::contents::Holds::of_this`; realuse-r4-1, the
//! independent review's finding 1).
//!
//! An input is read three ways: as the front of a disk of 512-byte
//! sectors, as it is, which fuzzes the table's own checks; and sealed into
//! a GUID table its first 24 bytes shape -- the sectors the table says the
//! disk has, its one partition's first sector and its length, three numbers
//! of eight bytes each, least significant first -- the rest of it that
//! partition's first bytes, the partition an ESP and then a pool's member,
//! so that the fuzzer reaches every extent a whole table can name, the
//! disk's real end among them, the FAT reader behind an ESP -- the machine's
//! ID, its settings and the UKIs its directory names -- and the reader
//! of ZFS's labels behind a member. Its seeds are a blank front, a DOS
//! table, a table that fits and one whose ESP lies past the disk.
//!
//! Checksums: the CRC32 of the GUID table's header and of its entry array,
//! recomputed by `sealed`, which has the image crate's own writer of tables
//! (`atomos_boot_disk::gpt::write`) seal the table it lays the input behind.

use std::cell::RefCell;

use atomos_boot_disk::gpt::{Guid, Kind, Partition, Table};
use atomos_boot_disk::sector::Size;
use atomos_fat::medium::{Medium, Source};
use atomos_installer::contents::{self, Holds};

/// How large the disk the reading is told of is, whatever its table says.
const DISK: u64 = 96 << 20;

/// The serial the disk is named by: its sealed table is `box`'s on it, so
/// that the machine's own disk and another's are both reached.
const SERIAL: &str = "S1";

/// How long the numbers that shape the table are: three of eight bytes.
const SHAPE: usize = 24;

/// A disk of noughts, but for the stretches laid on it.
struct Laid {
    stretches: RefCell<Vec<(u64, Vec<u8>)>>,
}

impl Source for Laid {
    fn load(&self, bytes: &mut [u8], at: u64) -> std::io::Result<()> {
        bytes.fill(0);
        for (from, stretch) in self.stretches.borrow().iter() {
            let start = at.max(*from);
            let end = at
                .saturating_add(bytes.len() as u64)
                .min(from.saturating_add(stretch.len() as u64));
            if start < end {
                let (into, out) = ((start - at) as usize, (start - from) as usize);
                let length = (end - start) as usize;
                bytes[into..into + length].copy_from_slice(&stretch[out..out + length]);
            }
        }
        Ok(())
    }
}

impl Medium for Laid {
    fn store(&self, _: &[u8], _: u64) -> std::io::Result<()> {
        Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
    }

    fn settled(&self) -> std::io::Result<()> {
        Ok(())
    }
}

/// What the disk `laid` holds, held to what a reading may say.
fn held(laid: &Laid) {
    // No certificates vouch for anything here: no version is read, and so
    // no disk is this machine's installation, whatever its table says.
    let Ok(holds) = contents::read(laid, Size::Bytes512, DISK, None) else {
        return;
    };
    if let Holds::Atomos { versions, .. } = &holds {
        assert!(versions.is_empty());
    }
    for machine in ["box", "gw"] {
        assert!(!holds.of_this(machine, SERIAL));
    }
    assert!(!holds.to_string().is_empty());
}

/// One run: the input as a disk's front, then as its ESP's, then as a
/// pool member's.
fn exercise(data: &[u8]) {
    held(&Laid {
        stretches: RefCell::new(vec![(0, data.to_vec())]),
    });
    for kind in [Kind::EfiSystem, Kind::PoolMember] {
        if let Some(laid) = sealed(data, kind) {
            held(&laid);
        }
    }
}

/// A disk whose GUID table, shaped by the input's first [`SHAPE`] bytes
/// and sealed by the image crate's writer, names one partition of `kind`,
/// the rest of the input its first bytes. None where the writer refuses
/// the table, or the partition lies where no byte of a disk can.
fn sealed(data: &[u8], kind: Kind) -> Option<Laid> {
    let mut shape = [0; SHAPE];
    let taken = data.len().min(SHAPE);
    shape[..taken].copy_from_slice(&data[..taken]);
    let number = |at: usize| {
        let mut bytes = [0; 8];
        bytes.copy_from_slice(&shape[at..at + 8]);
        u64::from_le_bytes(bytes)
    };
    let (sectors, first, length) = (number(0), number(8), number(16));
    let per = Size::Bytes512.bytes();
    let table = atomos_boot_disk::gpt::write(&Table {
        guid: atomos_installer::layout::disk_guid("box", SERIAL),
        sector: Size::Bytes512,
        sectors,
        partitions: vec![Partition {
            kind,
            guid: Guid::from_bytes([1; 16]),
            first,
            sectors: length,
            name: "the input's".to_owned(),
        }],
    })
    .ok()?;
    let back = sectors
        .checked_mul(per)?
        .checked_sub(table.back.len() as u64)?;
    Some(Laid {
        stretches: RefCell::new(vec![
            (0, table.front),
            (back, table.back),
            (first.checked_mul(per)?, data[taken..].to_vec()),
        ]),
    })
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
