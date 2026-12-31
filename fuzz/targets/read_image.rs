// SPDX-License-Identifier: Apache-2.0

//! What `atomos test <image>` reads an image it is handed with (§7: every
//! parser boundary; M0.17): the format -- a UKI, raw, qcow2, or a VMDK
//! descriptor, which holds no disk -- then the GPT for the ESP, then FAT32
//! for the boot file; and what systemd's stub would measure of the bytes as a UKI, which
//! reads its section table (decision 0065). The image may be anyone's: each
//! reading ends in the UKI or in an error, never in a panic, a loop or an
//! allocation the file asked for -- and so are its profiles, each measured
//! as the stub measures it started in that profile (roadmap M8.24), and the
//! entries systemd-boot's menu makes of it as a UKI and as a `.conf`,
//! ranked, chosen by a `default` pattern and titled by the one model of the
//! menu (roadmap M9.84 and M8.32) -- the same of what a disk's reader reads
//! of it for the menu as of the whole; and the release its stub names in
//! its `.sdmagic`, read as the image check reads it (roadmap M4.304).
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
    let entries = atomos_checksum::IEEE.checksum(sealed.get(start..start.checked_add(length)?)?);
    sealed[sector + 88..sector + 92].copy_from_slice(&entries.to_le_bytes());
    sealed[sector + 16..sector + 20].fill(0);
    let header = atomos_checksum::IEEE.checksum(&sealed[sector..sector + 92]);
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
    let _ = read::started_in(&[
        ("EFI/Linux/atomos_1.efi", overlay),
        ("EFI/Linux/atomos_2+1-1.efi", beneath),
        ("loader/entries/atomos_3.conf", data),
        ("loader/loader.conf", data),
    ]);
    menu(data);
    for phase in [
        atomos_image::pcr::Phase::Moment,
        atomos_image::pcr::Phase::Ready,
    ] {
        let _ = atomos_image::pcr::policy_of(data, phase);
    }
    let _ = atomos_image::pcr::stub_release(data);
    if let Ok(profiles) = uki::profiles(data) {
        // Every profile the table says it carries, and the one past them.
        for profile in 0..=profiles.min(8) {
            let _ = atomos_image::pcr::measured(data, profile);
            let _ = uki::carried_in(data, uki::Section::Cmdline, profile);
        }
    }
}

/// The menu systemd-boot makes of `data` as a UKI and as a `.conf` whose
/// every program is there: ranked, its first chosen, and titled.
fn menu(data: &[u8]) {
    use atomos_image::boot_entries::{of_conf, of_uki, ranked, started, titles};
    let menu = ranked(
        of_uki("atomos_1+2-1.efi", data)
            .into_iter()
            .chain(of_conf("atomos_1.conf", data, |_| true))
            .collect(),
    );
    let shown = titles(&menu);
    assert_eq!(shown.len(), menu.len());
    let _ = started(&menu, None, |_, _| true);
    // The settings' `default`, any pattern, matched as systemd-boot matches
    // it against every ID of the menu.
    let pattern = String::from_utf8_lossy(data);
    let _ = started(&menu, Some(&pattern), |_, _| false);
    // What the menu reads of a UKI on a disk, a part at a time, makes the
    // entries the whole makes (roadmap M9.84).
    let part = uki::menu_part(data.len() as u64, |at, into: &mut [u8]| {
        let at = usize::try_from(at).map_err(|_| ())?;
        let read = data.get(at..at + into.len()).ok_or(())?;
        into.copy_from_slice(read);
        Ok::<(), ()>(())
    });
    if let Ok(part) = part {
        assert_eq!(of_uki("atomos_1.efi", &part), of_uki("atomos_1.efi", data));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
