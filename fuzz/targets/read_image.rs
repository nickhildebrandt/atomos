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
//! Checksums: the one-byte checksum of a FAT long name over its 8.3 alias, a
//! mismatch dropping the long name.

use std::io::Cursor;
use std::path::Path;

use atomos_image::read;

/// One run: the bytes as an image file.
fn exercise(data: &[u8]) {
    let _ = read::from_reader(Cursor::new(data), data.len() as u64, Path::new("input"));
    let _ = read::esp_from_reader(Cursor::new(data), data.len() as u64, Path::new("input"));
    let (overlay, beneath) = data.split_at(data.len() / 2);
    let _ = read::overlay_from_reader(
        Cursor::new(overlay),
        (Cursor::new(beneath), beneath.len() as u64),
        (Path::new("input"), Path::new("/image")),
    );
    let _ = atomos_image::pcr::policy_of(data);
    if let Ok(profiles) = atomos_image::uki::profiles(data) {
        // Every profile the table says it carries, and the one past them.
        for profile in 0..=profiles.min(8) {
            let _ = atomos_image::pcr::measured(data, profile);
            let _ =
                atomos_image::uki::carried_in(data, atomos_image::uki::Section::Cmdline, profile);
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
