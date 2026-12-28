// SPDX-License-Identifier: Apache-2.0

//! A disk's serial, read once from what the kernel shows of it and spelled
//! as udev spells it: the one string the machine's hardware record writes
//! ([`crate::disk::Identity`]), atomos Setup's description of a disk shows,
//! the installer holds a disk to and finds it by in udev's links in
//! `/dev/disk/by-id`, and a settings file names the disk by (the
//! coordinator's ruling of 2026-12-27 on the disk identity, option B).
//!
//! **Where the kernel shows it** ([`shown`]): a disk's own -- a virtio
//! disk's `serial` -- else the unit serial number its SCSI device answers
//! in its page of vital product data 0x80 -- a SAS disk's, or a SATA
//! disk's as libata answers for it from IDENTIFY -- else the nearest
//! device above it that says one -- an `NVMe` controller's -- up to the USB
//! device it is: a stick's own, or the bridge's above a disk that does not
//! come out ([`Shown::Bridge`]), which is no serial of the disk's. An `NVMe`
//! namespace shares its controller's serial; what tells namespaces apart is
//! their own identifier ([`namespace`]), never the serial.
//!
//! **How udev spells it** ([`spelled`]): as `ata_id` writes `ID_SERIAL_SHORT`
//! -- systemd's `udev_replace_whitespace` and then `udev_replace_chars`
//! with nothing more allowed (systemd 257.13, `src/shared/udev-util.c`,
//! applied in `src/udev/ata_id/ata_id.c` lines 466 and 467), the version
//! atomos ships. A serial with white space within it is spelled otherwise
//! by the rules that take `$attr{serial}` -- a virtio disk's link keeps
//! the space and is split at it, an `NVMe` disk's has each white space
//! replaced on its own -- which no such disk is known to say.

use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use crate::inventory::Unread;

/// What the kernel shows as a disk's serial, spelled ([`spelled`]), and
/// whose it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shown {
    /// The disk's own: a virtio disk's, the unit serial number its SCSI
    /// device answers, its `NVMe` controller's, or the USB device's a disk
    /// that comes out is -- a stick's, which udev names it by (`usb_id`).
    Disk(String),
    /// The USB bridge's above a disk that does not come out -- an
    /// enclosure's -- which udev asks for the serial of the disk behind it
    /// (`ata_id` before `usb_id`, for `removable` nought): no serial of the
    /// disk's.
    Bridge(String),
}

/// How many devices above a disk a serial is looked for in: more than any
/// nesting of a disk below its USB device.
const ABOVE: usize = 8;

/// The serial the kernel shows of the disk at `at` -- its directory under
/// `/sys/class/block`, `/sys/block` or `/sys/dev/block` -- and whose it
/// is: none where it shows none, or one that spells to nothing.
///
/// # Errors
///
/// A file of the serial's that cannot be read, or a page 0x80 that is not
/// one.
pub fn shown(at: &Path) -> Result<Option<Shown>, Unread> {
    let spelled_at = |path: &Path| -> Result<Option<String>, Unread> {
        Ok(crate::inventory::bytes(path)?
            .map(|read| spelled(&read))
            .filter(|serial| !serial.is_empty()))
    };
    if let Some(own) = spelled_at(&at.join("serial"))? {
        return Ok(Some(Shown::Disk(own)));
    }
    let page_at = at.join("device/vpd_pg80");
    if let Some(page) = crate::inventory::bytes(&page_at)? {
        let serial = crate::sysfs::unit_serial(&page)
            .ok_or_else(|| crate::inventory::malformed(&page_at, &format!("{page:?}")))?;
        let serial = spelled(serial);
        if !serial.is_empty() {
            return Ok(Some(Shown::Disk(serial)));
        }
    }
    let Ok(device) = std::fs::canonicalize(at.join("device")) else {
        return Ok(None);
    };
    for above in device.ancestors().take(ABOVE) {
        let serial = spelled_at(&above.join("serial"))?;
        // A USB device ends the search, with its serial or without: what
        // is above it, its hub's, is no serial of the disk's.
        if above.join("idVendor").exists() {
            let comes_out = crate::inventory::said(&at.join("removable"))?.as_deref() == Some(b"1");
            return Ok(serial.map(|serial| {
                if comes_out {
                    Shown::Disk(serial)
                } else {
                    Shown::Bridge(serial)
                }
            }));
        }
        if let Some(serial) = serial {
            return Ok(Some(Shown::Disk(serial)));
        }
    }
    Ok(None)
}

/// The disk's own serial the kernel shows of the disk at `at`
/// ([`shown`]), none for a bridge's: what names the disk.
///
/// # Errors
///
/// As [`shown`].
pub fn of_the_disk(at: &Path) -> Result<Option<String>, Unread> {
    Ok(match shown(at)? {
        Some(Shown::Disk(serial)) => Some(serial),
        Some(Shown::Bridge(_)) | None => None,
    })
}

/// What tells an `NVMe` namespace at `at` apart from the others of its
/// controller, whose serial they share: its NGUID, else its EUI-64, else
/// its number -- as the kernel writes the first two
/// (`drivers/nvme/host/sysfs.c`, `%pU` and `%8ph`), the EUI-64 as sixteen
/// hexadecimal digits; none for a disk that is no namespace.
///
/// # Errors
///
/// A file of the namespace's that cannot be read, or says what its driver
/// never writes.
pub fn namespace(at: &Path) -> Result<Option<String>, Unread> {
    let nguid_at = at.join("nguid");
    if let Some(nguid) = crate::inventory::bytes(&nguid_at)? {
        let said = String::from_utf8_lossy(&nguid);
        return crate::sysfs::guid(&said)
            .map(|guid| Some(guid.to_owned()))
            .ok_or_else(|| crate::inventory::malformed(&nguid_at, &said));
    }
    let eui_at = at.join("eui");
    if let Some(eui) = crate::inventory::bytes(&eui_at)? {
        let said = String::from_utf8_lossy(&eui);
        return crate::sysfs::eui64(&said)
            .map(|eui| Some(atomos_hexadecimal::encode(eui)))
            .ok_or_else(|| crate::inventory::malformed(&eui_at, &said));
    }
    Ok(crate::inventory::said(&at.join("nsid"))?
        .map(|nsid| crate::inventory::escaped(std::ffi::OsStr::from_bytes(&nsid))))
}

/// The bytes `read` -- a serial as a disk's driver gives it -- as udev
/// spells it (systemd 257.13): up to the first NUL; the blanks C's
/// `isspace` names, `\v` and `\f` among them, made one `_` for each run of
/// them, none for a run at the end, and none at the start but what
/// `strspn(" \t\n\r")` passes over -- so a leading `\v` is a leading `_`;
/// then each byte that is no letter or digit, none of `#+-.:=@_`, no `\`
/// starting an escape `\x` and no part of a character of UTF-8 beyond
/// ASCII, a `_`.
#[must_use]
pub fn spelled(read: &[u8]) -> String {
    let read = read.split(|byte| *byte == 0).next().unwrap_or_default();
    let space = |byte: &u8| matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r');
    let start = read
        .iter()
        .position(|byte| !matches!(byte, b' ' | b'\t' | b'\n' | b'\r'))
        .unwrap_or(read.len());
    let mut joined = Vec::with_capacity(read.len());
    let mut in_space = false;
    for byte in &read[start..] {
        if space(byte) {
            in_space = true;
            continue;
        }
        if in_space {
            joined.push(b'_');
            in_space = false;
        }
        joined.push(*byte);
    }
    let mut written = String::with_capacity(joined.len());
    for chunk in joined.utf8_chunks() {
        let mut characters = chunk.valid().chars().peekable();
        while let Some(character) = characters.next() {
            if character == '\\' && characters.next_if_eq(&'x').is_some() {
                written.push_str("\\x");
                continue;
            }
            let kept = character.is_ascii_alphanumeric()
                || "#+-.:=@_".contains(character)
                || !character.is_ascii();
            written.push(if kept { character } else { '_' });
        }
        written.extend(std::iter::repeat_n('_', chunk.invalid().len()));
    }
    written
}

/// Whether `text` is a serial as udev spells one ([`spelled`]): not empty,
/// and spelled as it is -- what a settings file may name a disk by, and
/// what a record's identity of a disk with a serial is.
#[must_use]
pub fn is_spelled(text: &str) -> bool {
    !text.is_empty() && spelled(text.as_bytes()) == text
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Shown, is_spelled, namespace, shown, spelled};

    /// The file `path` under `at`, written with `contents`.
    fn put(at: &Path, path: &str, contents: &[u8]) {
        let path = at.join(path);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
        std::fs::write(path, contents).expect("written");
    }

    /// Verifies: REQ-STORAGE-348. Technique: partition. Oracle: reference.
    #[test]
    fn a_serial_is_spelled_as_udev_spells_it() {
        // Requirement: the one serial (the coordinator's ruling of
        // 2026-12-27, option B), spelled as udev spells it. Technique:
        // partition over udev's two functions -- a space inside, spaces
        // leading and trailing, a slash, a byte beyond ASCII that is no
        // UTF-8 and one that is, an empty serial -- and systemd's own
        // cases. Oracle: systemd 257.13 (the Debian archive's
        // `systemd_257.13.orig.tar.gz`, SHA-256 1eb7d5f9ff8a426f...):
        // `src/test/test-udev-util.c`'s cases of `udev_replace_whitespace`
        // verbatim, and `udev_replace_chars(serial, NULL)` of
        // `src/shared/udev-util.c` with `allow_listed_char_for_devnode` of
        // `src/shared/device-nodes.c`, as `ata_id` applies the two to
        // `ID_SERIAL_SHORT`.
        for (read, written) in [
            // systemd's own cases (test-udev-util.c, the whole length).
            (&b"hogehoge"[..], "hogehoge"),
            (b"hoge  hoge", "hoge_hoge"),
            (b"  hoge  hoge  ", "hoge_hoge"),
            (b"     ", ""),
            (b"hoge ", "hoge"),
            // A space inside, and leading and trailing spaces.
            (b"WD-WCC4 E1", "WD-WCC4_E1"),
            (b"   S5GXNJ0XA07678R     \n", "S5GXNJ0XA07678R"),
            // `strspn(WHITESPACE)` passes over " \t\n\r" alone: a leading
            // `\v` or `\f` is a run of `isspace` the next character ends.
            (b"\x0bA", "_A"),
            (b"\x0c \tA", "_A"),
            (b"  WD-WCC4 E1 \t\x0b\x0c\r X\n", "WD-WCC4_E1_X"),
            // A slash, and what else no device's name holds.
            (b"a/b*c\x07d", "a_b_c_d"),
            (b"#+-.:=@_", "#+-.:=@_"),
            (b"a\\x41\\b", "a\\x41_b"),
            // Beyond ASCII: UTF-8 kept, a byte of none one `_` each.
            (
                "Gr\u{fc}\u{df}e \u{fffd}".as_bytes(),
                "Gr\u{fc}\u{df}e_\u{fffd}",
            ),
            (b"A\xff\xfeB\xe2\x82", "A__B__"),
            // Empty, and the C string's end.
            (b"", ""),
            (b" \n", ""),
            (b"AB\0CD", "AB"),
        ] {
            assert_eq!(spelled(read), written, "{read:?}");
        }
        assert!(is_spelled("S5GXNJ0XA07678R") && is_spelled("Gr\u{fc}\u{df}e_\u{fffd}"));
        for unspelled in ["", "a b", "a/b", "[vda]", " S1"] {
            assert!(!is_spelled(unspelled), "{unspelled:?}");
        }
    }

    /// Verifies: REQ-STORAGE-348. Technique: partition. Oracle: specification.
    #[test]
    fn a_disk_s_serial_is_the_kernel_s_nearest_one_as_udev_spells_it() {
        // Partition over where the kernel shows a disk's serial: its own (a
        // virtio disk), its SCSI device's unit serial number page (SATA,
        // SAS), its controller's (NVMe), none -- blank, nothing above it --
        // and nothing at all; a page that is none is refused. The oracle is
        // the kernel's sysfs layout of each.
        let disk = |serial: &str| Some(Shown::Disk(serial.to_owned()));
        let directory = tempfile::tempdir().expect("a directory");
        let controller = directory.path().join("pci/nvme/nvme0");
        std::fs::create_dir_all(&controller).expect("made");
        let sys = directory.path().join("259:0");
        std::fs::create_dir_all(&sys).expect("made");
        assert_eq!(shown(&sys).expect("read"), None, "nothing shown");
        std::os::unix::fs::symlink(&controller, sys.join("device")).expect("a link");
        assert_eq!(shown(&sys).expect("read"), None, "nothing above it");
        std::fs::write(controller.join("serial"), "S5GXNJ0XA07678R     \n").expect("written");
        assert_eq!(shown(&sys).expect("read"), disk("S5GXNJ0XA07678R"));
        // The unit serial number its SCSI device answers before what is
        // above it -- a SATA disk's, as libata answers -- and a page that
        // holds blanks alone is no serial.
        for (page, serial) in [
            (&b"\x00\x80\x00\x14    1904E1E50870    "[..], "1904E1E50870"),
            (b"\x00\x80\x00\x02  ", "S5GXNJ0XA07678R"),
        ] {
            std::fs::write(controller.join("vpd_pg80"), page).expect("written");
            assert_eq!(shown(&sys).expect("read"), disk(serial), "{page:?}");
        }
        // A page that is none is refused, naming it.
        std::fs::write(controller.join("vpd_pg80"), b"\x00\x83\x00\x02S1").expect("written");
        let refused = shown(&sys).expect_err("no page 0x80");
        assert!(refused.path().ends_with("vpd_pg80"), "{refused:?}");
        std::fs::remove_file(controller.join("vpd_pg80")).expect("removed");
        // Its own before anything else, and a blank one is none.
        std::fs::write(sys.join("serial"), b"AB\xffC D\n").expect("written");
        assert_eq!(shown(&sys).expect("read"), disk("AB_C_D"));
        std::fs::write(sys.join("serial"), "   \n").expect("written");
        assert_eq!(shown(&sys).expect("read"), disk("S5GXNJ0XA07678R"));
    }

    #[test]
    fn a_usb_disk_s_serial_is_its_usb_device_s_and_never_its_hub_s() {
        // Partition over a disk on USB: its USB device without a serial --
        // the root hub above it shows its host controller's bus name as
        // `serial`, which is none of the disk's -- and with one, the disk's
        // own where the disk comes out (a stick, `usb_id`), its bridge's
        // where it does not (an enclosure, whose disk udev asks itself).
        // The oracle is udev's 60-persistent-storage.rules (systemd 257.13)
        // and the kernel's USB layout.
        let directory = tempfile::tempdir().expect("a directory");
        let hub = directory.path().join("usb1");
        let stick = hub.join("1-2");
        let scsi = stick.join("1-2:1.0/host0/target0:0:0/0:0:0:0");
        std::fs::create_dir_all(&scsi).expect("made");
        for device in [&hub, &stick] {
            std::fs::write(device.join("idVendor"), "0781\n").expect("written");
        }
        std::fs::write(hub.join("serial"), "0000:00:14.0\n").expect("written");
        let sys = directory.path().join("8:0");
        std::fs::create_dir_all(&sys).expect("made");
        std::os::unix::fs::symlink(&scsi, sys.join("device")).expect("a link");
        assert_eq!(shown(&sys).expect("read"), None, "the hub's is no disk's");
        std::fs::write(stick.join("serial"), "4C530001\n").expect("written");
        assert_eq!(
            shown(&sys).expect("read"),
            Some(Shown::Bridge("4C530001".to_owned())),
            "a disk that does not come out: its bridge's"
        );
        assert_eq!(super::of_the_disk(&sys).expect("read"), None);
        std::fs::write(sys.join("removable"), "1\n").expect("written");
        assert_eq!(
            shown(&sys).expect("read"),
            Some(Shown::Disk("4C530001".to_owned())),
            "a disk that comes out: its own"
        );
    }

    /// Verifies: REQ-STORAGE-348. Technique: partition. Oracle: specification.
    #[test]
    fn a_namespace_is_told_by_its_nguid_its_eui_64_or_its_number() {
        // Partition over what a namespace says: an NGUID, an EUI-64 alone,
        // its number alone, nothing (no namespace), and each identifier as
        // the kernel never writes it, refused naming the file. Oracle:
        // `drivers/nvme/host/sysfs.c` (`%pU`, `%8ph`).
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        assert_eq!(namespace(at).expect("read"), None);
        put(at, "nsid", b"2\n");
        assert_eq!(namespace(at).expect("read").as_deref(), Some("2"));
        put(at, "eui", b"00 25 38 5b 21 40 12 35\n");
        assert_eq!(
            namespace(at).expect("read").as_deref(),
            Some("0025385b21401235")
        );
        put(at, "nguid", b"0025385b-2140-1234-0000-000000000001\n");
        assert_eq!(
            namespace(at).expect("read").as_deref(),
            Some("0025385b-2140-1234-0000-000000000001")
        );
        for (file, contents) in [("nguid", &b"0025385b\n"[..]), ("eui", b"00 25\n")] {
            let directory = tempfile::tempdir().expect("a directory");
            put(directory.path(), file, contents);
            let refused = namespace(directory.path()).expect_err("refused");
            assert!(refused.path().ends_with(file), "{refused:?}");
        }
    }
}
