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
    if let Ok(profiles) = atomos_image::uki::profiles(data) {
        // Every profile the table says it carries, and the one past them.
        for profile in 0..=profiles.min(8) {
            let _ = atomos_image::pcr::measured(data, profile);
            let _ =
                atomos_image::uki::carried_in(data, atomos_image::uki::Section::Cmdline, profile);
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
    let part = atomos_image::uki::menu_part(data.len() as u64, |at, into: &mut [u8]| {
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
