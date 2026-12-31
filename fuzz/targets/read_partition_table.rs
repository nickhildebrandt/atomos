// SPDX-License-Identifier: Apache-2.0

//! What `atomos install --beside` reads of a disk that holds another system
//! (§7: every parser boundary; decision 0061): the front of its GUID
//! partition table, its partitions, its backup held to it, and the table
//! with the slots added. Whatever another system's tool wrote there, each
//! reading ends in a table or an error, never in a panic -- read in sectors
//! of 512 bytes and of 4096 alike.
//!
//! Each reading is made twice: of the bytes as they are, which fuzzes the
//! two checksums' own check, and of the bytes sealed again -- the entry
//! array's CRC32 and then the header's taken anew over what the input
//! holds -- which reaches what lies behind them: the header's usable
//! sectors and every entry's range (archreview-r28 R28-8: an entry ending
//! on the largest sector number aborted every caller, and no mutation
//! that keeps two CRC32s holding was ever found by the fuzzer). The
//! sealing is this harness's, never the product's: a table is read only
//! as its tool sealed it.
//!
//! Checksums: the CRC32 of the GPT header, over its 92 bytes with its own
//! field nought, and the CRC32 of its entry array, recomputed by `sealed`.

use atomos_boot_disk::gpt::{self, Kind, Partition};
use atomos_boot_disk::sector;

/// One run: the bytes as the front of a disk and its end, read in each
/// sector size a disk is laid out in (decision 0133) -- the same bytes a
/// table of 512-byte sectors in one reading, of 4096 in the other -- as
/// they are and sealed again.
fn exercise(data: &[u8]) {
    for size in sector::Size::ALL {
        read_as(data, size);
        read_as(&sealed(data, size), size);
    }
}

/// `data` as the front of a disk of `size`-byte sectors, noughts past its
/// end up to a whole front, with the checksums a GPT carries taken anew
/// over it as the specification says (the UEFI Specification 2.11, 5.3.2):
/// the entry array's at the header's byte 88, then the header's own over
/// its 92 bytes with that field nought, at byte 16.
fn sealed(data: &[u8], size: sector::Size) -> Vec<u8> {
    let one = usize::try_from(size.bytes()).unwrap_or(usize::MAX);
    let front = gpt::front_bytes(size);
    let mut sealed = data.to_vec();
    if sealed.len() < front {
        sealed.resize(front, 0);
    }
    let entries = atomos_checksum::IEEE.checksum(&sealed[2 * one..front]);
    sealed[one + 88..one + 92].copy_from_slice(&entries.to_le_bytes());
    sealed[one + 16..one + 20].fill(0);
    let header = atomos_checksum::IEEE.checksum(&sealed[one..one + 92]);
    sealed[one + 16..one + 20].copy_from_slice(&header.to_le_bytes());
    sealed
}

/// Every reading of `data` as a table of `size`-byte sectors: by the header
/// and the entries it says, of any count and size, as the image reader
/// reads a table, and as the table `atomos install --beside` edits.
fn read_as(data: &[u8], size: sector::Size) {
    let one = usize::try_from(size.bytes()).unwrap_or(usize::MAX);
    if let Ok(header) = gpt::header(data.get(one..).unwrap_or_default()) {
        let start = header.entries_at.saturating_mul(size.bytes());
        if let (Ok(start), Ok(length)) = (
            usize::try_from(start),
            usize::try_from(header.array_length()),
        ) {
            if let Some(array) = data.get(start..start.saturating_add(length)) {
                let _ = header.partitions(array);
            }
        }
    }
    let Ok(found) = gpt::read(data, size) else {
        return;
    };
    for held in found.held() {
        let _ = (held.extent.sectors(), held.extent.end());
    }
    let _ = found.backed_by(data.get(one..).unwrap_or_default());
    let _ = found.written_for(found.backup().wrapping_add(1));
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
