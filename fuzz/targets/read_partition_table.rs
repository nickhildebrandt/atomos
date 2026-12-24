// SPDX-License-Identifier: Apache-2.0

//! What `atomos install --beside` reads of a disk that holds another system
//! (§7: every parser boundary; decision 0061): the front of its GUID
//! partition table, its partitions, its backup held to it, and the table
//! with the slots added. Whatever another system's tool wrote there, each
//! reading ends in a table or an error, never in a panic -- read in sectors
//! of 512 bytes and of 4096 alike.
//!
//! The reader checks two CRC-32s before it reads a field: the header's and
//! the entry array's. Each input is read as it is, which reaches those
//! refusals, and again sealed: with both CRCs computed over the bytes as
//! a tool that writes a table computes them, so that a mutation of what
//! the header or an entry says reaches the reader behind its checksums
//! (CONTRIBUTING.md §7, C-FUZZ-2).

use atomos_image::gpt::{self, Kind, Partition};
use atomos_image::sector;

/// The header's bytes its CRC covers, the revision 1.0 header's size.
const HEADER: usize = 92;

/// The bytes with the CRCs of a table of `size`-byte sectors computed over
/// them, where they are long enough to hold its front: the entry array's
/// CRC written into the header first, then the header's over the header
/// with its own field zero (UEFI 2.10, section 5.3.2).
fn sealed(data: &[u8], size: sector::Size) -> Vec<u8> {
    let mut disk = data.to_vec();
    let one = usize::try_from(size.bytes()).unwrap_or(usize::MAX);
    if disk.len() >= gpt::front_bytes(size) {
        let entries = atomos_crc::IEEE.checksum(&disk[2 * one..gpt::front_bytes(size)]);
        disk[one + 88..one + 92].copy_from_slice(&entries.to_le_bytes());
        disk[one + 16..one + 20].fill(0);
        let header = atomos_crc::IEEE.checksum(&disk[one..one + HEADER]);
        disk[one + 16..one + 20].copy_from_slice(&header.to_le_bytes());
    }
    disk
}

/// One run: the bytes as the front of a disk and its end, read in each
/// sector size a disk is laid out in (decision 0133) -- the same bytes a
/// table of 512-byte sectors in one reading, of 4096 in the other -- as
/// they are and sealed.
fn exercise(data: &[u8]) {
    for size in sector::Size::ALL {
        examine(data, size);
        examine(&sealed(data, size), size);
    }
}

/// The bytes read as a table of `size`-byte sectors, and the table found
/// read whole, held to its backup and given the slots.
fn examine(data: &[u8], size: sector::Size) {
    let Ok(found) = gpt::read(data, size) else {
        return;
    };
    let one = usize::try_from(size.bytes()).unwrap_or(usize::MAX);
    let _ = found.held();
    let _ = found.backed_by(data.get(one..).unwrap_or_default());
    let _ = found.with(&[Partition {
        kind: Kind::Root,
        guid: found.guid(),
        first: 2048,
        sectors: 2048,
        name: "atomos".to_owned(),
    }]);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
