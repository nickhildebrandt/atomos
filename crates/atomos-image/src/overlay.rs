// SPDX-License-Identifier: Apache-2.0

//! The disk `atomos test` starts a disk image from: the image itself, beneath
//! a qcow2 overlay that holds its ESP written again around the test's UKI.
//!
//! A machine on a disk starts the version its ESP names, through the boot
//! loader at the fallback path, and `atomos-init` reads the system from a
//! slot on the disk whose ESP the firmware names (decision 0067). A test that
//! starts the test's UKI from a second disk beside the image's starts a
//! machine no installation has: the firmware names the second disk, which
//! holds no slot, and the slot on the image's disk is refused as another
//! machine's (`atomos-init`'s `machine_id::slot_holding`, stage 3 of
//! 59b5899a). So the machine is given one disk, as a real one has: every
//! byte the image's, but its ESP -- the same files, under the same names,
//! the version's UKI the test's and the list of its pools' members the
//! test's, which names the disks it stands in where the image's names
//! another's. The partition table, the ESP's GUID, both
//! slots and the pools' partitions are the image's own, read through the
//! overlay from the image, which QEMU opens read-only: the image under test
//! is never written to, and the firmware, systemd-boot, `atomos-init` and
//! `systemd-bless-boot` find what they find on an installed machine.

use std::io::Write;
use std::path::{Path, PathBuf};

use crate::disk::MEMBERS_FILE;
use crate::qcow2::{self, Backing, Packed};
use crate::read::{self, Esp};
use crate::sparse::{Disk, Extent, SECTOR};

/// What the overlay starts in place of what the image does.
#[derive(Debug, Clone, Copy)]
pub struct Started<'a> {
    /// The test's UKI: in place of the one the image starts, under its name.
    pub uki: &'a [u8],
    /// The list of the pools' members, in place of the image's: the members
    /// the image's own disk holds, and the disks the test stands in for the
    /// rest (Q-370). An empty list is none.
    pub members: &'a [u8],
}

/// Why the overlay could not be written.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The image could not be read.
    #[error(transparent)]
    Read(#[from] read::Error),
    /// The image's absolute path, which the overlay names it by, could not
    /// be found.
    #[error("finding where {} is", path.display())]
    Unfound {
        /// The image.
        path: PathBuf,
        /// What the system said.
        source: std::io::Error,
    },
    /// An ESP larger than a FAT32 volume's count of sectors holds.
    #[error("an EFI System Partition of {bytes} bytes, past what FAT32 counts")]
    EspOversized {
        /// Its size.
        bytes: u64,
    },
    /// The ESP could not be written again: a name FAT does not hold, or a
    /// UKI the partition cannot.
    #[error("the EFI System Partition")]
    Esp(#[from] crate::fat::Error),
    /// The overlay could not be written.
    #[error("the overlay")]
    Overlay(#[from] qcow2::Error),
}

/// Write the disk the disk image at `image` is started from as `started`
/// says, to `out`: a qcow2 over `image`, named by its absolute path, that
/// holds the image's ESP written again ([`esp`]) and nothing else.
///
/// # Errors
///
/// [`Error`]: an image that is no disk with an ESP this reads, one whose
/// path cannot be found, an ESP that cannot be written again, or an
/// overlay that cannot be written.
pub fn write(image: &Path, started: Started<'_>, out: &mut impl Write) -> Result<Packed, Error> {
    let backing = std::fs::canonicalize(image).map_err(|source| Error::Unfound {
        path: image.to_owned(),
        source,
    })?;
    written(&read::esp(&backing)?, &backing, started, out)
}

/// [`write`], of the ESP `esp` of the disk at `backing`.
fn written(
    esp: &Esp,
    backing: &Path,
    started: Started<'_>,
    out: &mut impl Write,
) -> Result<Packed, Error> {
    // In the disk's own sectors, as the image was laid out (decision 0133).
    let sectors = u32::try_from(esp.size / esp.sector.bytes())
        .map_err(|_| Error::EspOversized { bytes: esp.size })?;
    // Where it begins, which its boot sector says: past what FAT32 counts,
    // the most it does, as nothing reads it to find the partition.
    let first = u32::try_from(esp.at / esp.sector.bytes()).unwrap_or(u32::MAX);
    let volume = crate::fat::written(
        self::esp(esp, started)
            .into_iter()
            .map(|(path, contents)| (path, std::borrow::Cow::Borrowed(contents))),
        (first, sectors),
        esp.sector,
    )?;
    let extents: Vec<Extent<'_>> = volume
        .pieces
        .iter()
        .map(|piece| Extent {
            at: esp.at + piece.at,
            bytes: &piece.bytes,
        })
        .collect();
    Ok(qcow2::overlay(
        &Disk {
            sectors: esp.disk / SECTOR,
            extents: &extents,
        },
        &Backing {
            file: backing,
            format: esp.format.qemu().unwrap_or_default(),
            covered: esp.at..esp.at + esp.size,
        },
        out,
    )?)
}

/// The files of the ESP `esp` again, as `started` says: each under the
/// path it has there, in its order, but the UKI the disk starts -- the
/// test's in its place -- and the list of the pools' members, the test's
/// at the end, where it has one. A path is matched as FAT matches a name, in
/// any case.
#[must_use]
pub fn esp<'a>(esp: &'a Esp, started: Started<'a>) -> Vec<(&'a str, &'a [u8])> {
    let mut files: Vec<(&str, &[u8])> = esp
        .files
        .iter()
        .filter(|(path, _)| !path.eq_ignore_ascii_case(MEMBERS_FILE))
        .map(|(path, contents)| {
            if path.eq_ignore_ascii_case(&esp.started) {
                (path.as_str(), started.uki)
            } else {
                (path.as_str(), contents.as_slice())
            }
        })
        .collect();
    if !started.members.is_empty() {
        files.push((MEMBERS_FILE, started.members));
    }
    files
}

#[cfg(test)]
mod tests {
    use super::{Error, Started, esp, written};
    use crate::read::{Esp, Format};

    /// An ESP read off a disk: its loader, a version's UKI and its system
    /// entry, a list of its pools' members and a file of another's.
    fn read_off() -> Esp {
        Esp {
            format: Format::Raw,
            disk: 4 << 30,
            sector: crate::sector::Size::Bytes512,
            at: 1 << 20,
            size: 1 << 30,
            files: vec![
                (
                    "EFI/BOOT/BOOTX64.EFI".to_owned(),
                    b"MZ, systemd-boot".to_vec(),
                ),
                (
                    "EFI/ATOMOS/atomos_20261214T0900Z.efi".to_owned(),
                    b"MZ, the UKI that ships".to_vec(),
                ),
                (
                    "loader/entries/atomos_20261214T0900Z+3-0.conf".to_owned(),
                    b"efi /EFI/ATOMOS/atomos_20261214T0900Z.efi\n".to_vec(),
                ),
                ("EFI/ATOMOS/MEMBERS.ID".to_owned(), b"data:1 own\n".to_vec()),
                ("loader/random-seed".to_owned(), b"seed".to_vec()),
            ],
            started: "EFI/ATOMOS/atomos_20261214T0900Z.efi".to_owned(),
            state: crate::fat::State::CLEAN,
        }
    }

    #[test]
    fn the_esp_again_starts_the_test_s_uki_under_the_version_s_name() {
        let read = read_off();
        let again = esp(
            &read,
            Started {
                uki: b"MZ, the test's UKI",
                members: b"data:1 own\ndata:2 stood-in\n",
            },
        );
        assert_eq!(
            again,
            [
                ("EFI/BOOT/BOOTX64.EFI", b"MZ, systemd-boot".as_slice()),
                (
                    "EFI/ATOMOS/atomos_20261214T0900Z.efi",
                    b"MZ, the test's UKI".as_slice()
                ),
                (
                    "loader/entries/atomos_20261214T0900Z+3-0.conf",
                    b"efi /EFI/ATOMOS/atomos_20261214T0900Z.efi\n".as_slice()
                ),
                ("loader/random-seed", b"seed".as_slice()),
                (
                    "EFI/ATOMOS/MEMBERS.ID",
                    b"data:1 own\ndata:2 stood-in\n".as_slice()
                ),
            ]
        );
        // An empty list is none, whatever the image's said; and a disk that
        // starts the UKI at the fallback path -- found in any case -- has it
        // replaced there.
        let mut fallback = read_off();
        fallback.started = "efi/boot/bootx64.efi".to_owned();
        let again = esp(
            &fallback,
            Started {
                uki: b"MZ, the test's UKI",
                members: b"",
            },
        );
        assert_eq!(
            again,
            [
                ("EFI/BOOT/BOOTX64.EFI", b"MZ, the test's UKI".as_slice()),
                (
                    "EFI/ATOMOS/atomos_20261214T0900Z.efi",
                    b"MZ, the UKI that ships".as_slice()
                ),
                (
                    "loader/entries/atomos_20261214T0900Z+3-0.conf",
                    b"efi /EFI/ATOMOS/atomos_20261214T0900Z.efi\n".as_slice()
                ),
                ("loader/random-seed", b"seed".as_slice()),
            ]
        );
    }

    #[test]
    fn an_esp_larger_than_fat32_counts_or_holds_is_refused() {
        let mut read = read_off();
        read.size = (u64::from(u32::MAX) + 1) * 512;
        let started = Started {
            uki: b"MZ",
            members: b"",
        };
        let refused = written(
            &read,
            std::path::Path::new("/image"),
            started,
            &mut Vec::new(),
        )
        .expect_err("too large");
        assert!(matches!(refused, Error::EspOversized { bytes } if bytes == read.size));
        // One that cannot hold the UKI says so as the ESP's.
        let mut read = read_off();
        read.size = 1 << 20;
        let refused = written(
            &read,
            std::path::Path::new("/image"),
            started,
            &mut Vec::new(),
        )
        .expect_err("too small");
        assert!(matches!(refused, Error::Esp(_)), "{refused:?}");
        // And a backing file QEMU would not find, the overlay's.
        let refused = written(
            &read_off(),
            std::path::Path::new("image"),
            started,
            &mut Vec::new(),
        )
        .expect_err("relative");
        assert!(matches!(refused, Error::Overlay(_)), "{refused:?}");
    }
}
