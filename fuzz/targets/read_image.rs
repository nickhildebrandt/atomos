// SPDX-License-Identifier: Apache-2.0

//! What `atomos test <image>` reads an image it is handed with (§7: every
//! parser boundary; M0.17): the format -- a UKI, raw, qcow2, or a VMDK
//! descriptor, which holds no disk -- then the GPT for the ESP, then FAT32
//! for the boot file; and what systemd's stub would measure of the bytes as a UKI, which
//! reads its section table (decision 0065). The image may be anyone's: each
//! reading ends in the UKI or in an error, never in a panic, a loop or an
//! allocation the file asked for -- and so are its profiles, each measured
//! as the stub measures it started in that profile (roadmap M8.24).
//!
//! Each reading is made twice: of the bytes as they are, which fuzzes the
//! GPT's two checksums' own check, and of the bytes with a raw image's
//! table sealed again (`sealed`): the entry array's CRC32 over the entries
//! its header counts, then the header's -- which reaches the partitions and
//! the ESP behind them (archreview-r28 R28-8). The sealing is this
//! harness's, never the product's: a table is read only as its tool sealed
//! it. A qcow2's table lies in its clusters, and is read as the fuzzer made
//! it.
//!
//! Checksums: the CRC32s of a GPT's header and its entry array,
//! recomputed by `sealed` over a raw image's table; the one-byte checksum of
//! a FAT long name over its 8.3 alias stops no reading, a mismatch only
//! dropping the long name for the alias.

use std::io::Cursor;
use std::path::Path;

use atomos_boot_disk::uki;
use atomos_image::read;

/// One run: the bytes as an image file, as they are and with a raw
/// image's table sealed again.
fn exercise(data: &[u8]) {
    read_as(data);
    if let Some(sealed) = sealed(data) {
        read_as(&sealed);
    }
}

/// `data` with the GPT of a raw image sealed again as the UEFI
/// Specification 2.10, 5.3.2 says: the CRC32 of the entry array the header
/// names -- its count times its size, at its sector -- at the header's byte
/// 88, then the header's own over its 92 bytes with that field nought, at
/// byte 16. The header where the image reader looks for it, in sectors of
/// 512 bytes or of 4096; nothing where there is none, or where the entries
/// it names lie past the bytes or are larger than any table the reader
/// takes.
fn sealed(data: &[u8]) -> Option<Vec<u8>> {
    let signed = |at: usize| data.get(at..at + 8) == Some(&b"EFI PART"[..]);
    let sector = [512usize, 4096].into_iter().find(|at| signed(*at))?;
    // The whole header there, or nothing to seal.
    data.get(sector..sector + 92)?;
    let mut sealed = data.to_vec();
    let small = |bytes: &[u8], at: usize| {
        bytes
            .get(sector + at..sector + at + 4)
            .and_then(|field| field.try_into().ok())
            .map(u32::from_le_bytes)
    };
    let (count, size) = (small(&sealed, 80)?, small(&sealed, 84)?);
    if count > 1024 || size > 4096 {
        return None;
    }
    let first = u64::from_le_bytes(sealed.get(sector + 72..sector + 80)?.try_into().ok()?);
    let start = usize::try_from(first).ok()?.checked_mul(sector)?;
    let length = usize::try_from(count).ok()? * usize::try_from(size).ok()?;
    let entries = atomos_crc::IEEE.checksum(sealed.get(start..start.checked_add(length)?)?);
    sealed[sector + 88..sector + 92].copy_from_slice(&entries.to_le_bytes());
    sealed[sector + 16..sector + 20].fill(0);
    let header = atomos_crc::IEEE.checksum(&sealed[sector..sector + 92]);
    sealed[sector + 16..sector + 20].copy_from_slice(&header.to_le_bytes());
    Some(sealed)
}

/// Every reading of `data` as an image file.
fn read_as(data: &[u8]) {
    let _ = read::from_reader(Cursor::new(data), data.len() as u64, Path::new("input"));
    let _ = read::esp_from_reader(Cursor::new(data), data.len() as u64, Path::new("input"));
    let (overlay, beneath) = data.split_at(data.len() / 2);
    let _ = read::overlay_from_reader(
        Cursor::new(overlay),
        (Cursor::new(beneath), beneath.len() as u64),
        (Path::new("input"), Path::new("/image")),
    );
    let _ = atomos_image::pcr::policy_of(data);
    if let Ok(profiles) = uki::profiles(data) {
        // Every profile the table says it carries, and the one past them.
        for profile in 0..=profiles.min(8) {
            let _ = atomos_image::pcr::measured(data, profile);
            let _ = uki::carried_in(data, uki::Section::Cmdline, profile);
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
