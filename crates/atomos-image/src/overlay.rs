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

atomos_error::error! {
    /// Why the overlay could not be written.
    #[derive(Debug)]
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
            #[source]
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
        Esp(#[from] atomos_fat::write::Error),
        /// The overlay could not be written.
        #[error("the overlay")]
        Overlay(#[from] qcow2::Error),
        /// Which UKI the image's ESP starts is not known.
        #[error("the UKI the image's EFI System Partition starts")]
        Started(#[source] read::Unreadable),
        /// The ESP written again would start another UKI than the test's: the
        /// test's says another version, or none, than the one it is laid over.
        #[error(
            "systemd-boot would start {started} of the EFI System Partition written again, not the \
             test's UKI laid under {laid}"
        )]
        Unstarted {
            /// Where the test's UKI is laid.
            laid: String,
            /// What would start instead.
            started: String,
        },
    }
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
    let volume = atomos_fat::write::written(
        self::esp(esp, started)?
            .into_iter()
            .map(|(path, contents)| (path, std::borrow::Cow::Borrowed(contents))),
        atomos_fat::write::Layout {
            hidden: first,
            sectors,
            sector: esp.sector.fat(),
        },
        &atomos_fat::write::Format::ESP,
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
/// path it has there, in its order, but the UKI the disk starts
/// ([`Esp::started`]) -- the test's in its place -- and the list of the
/// pools' members, the test's at the end, where it has one. A path is
/// matched as FAT matches a name, in any case. What systemd-boot starts of
/// them is held to be the test's UKI ([`read::started_in`]), so that the
/// machine starts the image under test and no other version beside it.
///
/// # Errors
///
/// [`Error::Started`] where which UKI the image's ESP starts is not known,
/// and [`Error::Unstarted`] where systemd-boot would start another than the
/// test's.
pub fn esp<'a>(esp: &'a Esp, started: Started<'a>) -> Result<Vec<(&'a str, &'a [u8])>, Error> {
    let laid = esp.started().map_err(Error::Started)?;
    let mut files: Vec<(&str, &[u8])> = esp
        .files
        .iter()
        .filter(|(path, _)| !path.eq_ignore_ascii_case(MEMBERS_FILE))
        .map(|(path, contents)| {
            if path.eq_ignore_ascii_case(&laid) {
                (path.as_str(), started.uki)
            } else {
                (path.as_str(), contents.as_slice())
            }
        })
        .collect();
    if !started.members.is_empty() {
        files.push((MEMBERS_FILE, started.members));
    }
    match read::started_in(&files) {
        Ok(again) if again.eq_ignore_ascii_case(&laid) => Ok(files),
        Ok(again) => Err(Error::Unstarted {
            laid,
            started: again,
        }),
        Err(why) => Err(Error::Started(why)),
    }
}

#[cfg(test)]
mod tests {
    use atomos_testkit::uki::of_version;

    use super::{Error, Started, esp, written};
    use crate::entries::{self, Kind, Version};
    use crate::read::{Esp, Format};

    /// The version the image's UKI says.
    const VERSION: &str = "20261214t0900z";

    /// The system entry of [`VERSION`], on trial, as an update lays it.
    const ENTRY: &str = "loader/entries/atomos_20261214t0900z+3-0.conf";

    /// An entry's text of [`VERSION`].
    fn entry(kind: Kind) -> Vec<u8> {
        entries::installed(Version::new(VERSION).expect("a version"), kind).into_bytes()
    }

    /// An ESP read off a disk: its loader and its settings, a version's
    /// UKI and its two entries, a list of its pools' members and a file of
    /// another's.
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
                    "EFI/ATOMOS/atomos_20261214t0900z.efi".to_owned(),
                    of_version(VERSION, "the UKI that ships"),
                ),
                (ENTRY.to_owned(), entry(Kind::System)),
                (
                    "loader/entries/atomos_20261214t0900z-setup.conf".to_owned(),
                    entry(Kind::Setup),
                ),
                (
                    entries::LOADER_CONF.to_owned(),
                    entries::loader_conf().into_bytes(),
                ),
                ("EFI/ATOMOS/MEMBERS.ID".to_owned(), b"data:1 own\n".to_vec()),
                ("loader/random-seed".to_owned(), b"seed".to_vec()),
            ],
            state: atomos_fat::boot::State {
                held_for_writing: false,
                shut_down_uncleanly: false,
                disk_error: false,
            },
        }
    }

    /// Verifies: REQ-BOOT-216, REQ-BOOT-233. Technique: scenario. Oracle:
    /// specification.
    #[test]
    fn the_esp_again_starts_the_test_s_uki_under_the_version_s_name() {
        // decision 0067, roadmap M9.84 and M8.32 -- the test's UKI is laid
        // over the one the version's system entry starts, and is the one
        // it starts then, whatever version it says: an entry ranks by its
        // own lines. Technique: equivalence partition, a version's UKI, of
        // the version and of an older one, and the fallback path's. Oracle:
        // the one model of the menu.
        let read = read_off();
        for test in [
            of_version(VERSION, "the test's UKI"),
            of_version("20261001t0900z", "an older test's UKI"),
        ] {
            let again = esp(
                &read,
                Started {
                    uki: &test,
                    members: b"data:1 own\ndata:2 stood-in\n",
                },
            )
            .expect("laid");
            let system = entry(Kind::System);
            let setup = entry(Kind::Setup);
            let conf = entries::loader_conf();
            assert_eq!(
                again,
                [
                    ("EFI/BOOT/BOOTX64.EFI", b"MZ, systemd-boot".as_slice()),
                    ("EFI/ATOMOS/atomos_20261214t0900z.efi", test.as_slice()),
                    (ENTRY, system.as_slice()),
                    (
                        "loader/entries/atomos_20261214t0900z-setup.conf",
                        setup.as_slice()
                    ),
                    (entries::LOADER_CONF, conf.as_bytes()),
                    ("loader/random-seed", b"seed".as_slice()),
                    (
                        "EFI/ATOMOS/MEMBERS.ID",
                        b"data:1 own\ndata:2 stood-in\n".as_slice()
                    ),
                ]
            );
        }
        // An empty list is none, whatever the image's said; and a disk that
        // starts the UKI at the fallback path -- no entry -- has it replaced
        // there.
        let mut fallback = read_off();
        fallback.files.drain(1..5);
        let again = esp(
            &fallback,
            Started {
                uki: b"MZ, the test's UKI",
                members: b"",
            },
        )
        .expect("laid");
        assert_eq!(
            again,
            [
                ("EFI/BOOT/BOOTX64.EFI", b"MZ, the test's UKI".as_slice()),
                ("loader/random-seed", b"seed".as_slice()),
            ]
        );
    }

    /// An ESP whose versions are UKIs under `EFI/Linux/`, as systemd-boot
    /// makes entries of by itself: no entry of atomos's.
    fn unified_off() -> Esp {
        let mut read = read_off();
        read.files.drain(2..5);
        read.files[1].0 = "EFI/Linux/atomos_20261214t0900z+3-0.efi".to_owned();
        read
    }

    /// Verifies: REQ-BOOT-216, REQ-BOOT-217. Technique: partition. Oracle: specification.
    #[test]
    fn a_test_s_uki_that_would_not_start_where_it_is_laid_is_refused() {
        // roadmap M9.84 -- the machine starts the image under
        // test, never a version beside it. Technique: equivalence partition,
        // a test's UKI that says an older version than another beside it,
        // one that says none, and an ESP whose start is not known. Oracle:
        // the one model of the menu.
        let mut read = unified_off();
        read.files.push((
            "EFI/Linux/atomos_20261101t0900z.efi".to_owned(),
            of_version("20261101t0900z", "the version before"),
        ));
        let older = of_version("20261001t0900z", "the test's UKI");
        let refused = esp(
            &read,
            Started {
                uki: &older,
                members: b"",
            },
        )
        .expect_err("another starts");
        assert!(
            matches!(
                &refused,
                Error::Unstarted { laid, started }
                    if laid == "EFI/Linux/atomos_20261214t0900z+3-0.efi"
                        && started == "EFI/Linux/atomos_20261101t0900z.efi"
            ),
            "{refused:?}"
        );
        let refused = esp(
            &unified_off(),
            Started {
                uki: b"MZ, no UKI",
                members: b"",
            },
        )
        .expect_err("no entry");
        assert!(matches!(refused, Error::Started(_)), "{refused:?}");
        // An ESP of two UKIs systemd-boot ranks the same, of other bytes: one
        // name all in lower case, counted and uncounted.
        let mut tied = unified_off();
        tied.files.push((
            "EFI/Linux/atomos_20261214t0900z.efi".to_owned(),
            of_version(VERSION, "a copy, not the same bytes"),
        ));
        let refused = esp(
            &tied,
            Started {
                uki: &older,
                members: b"",
            },
        )
        .expect_err("a tie");
        assert!(
            matches!(&refused, Error::Started(crate::read::Unreadable::Tie(_))),
            "{refused:?}"
        );
    }

    #[test]
    fn an_esp_larger_than_fat32_counts_or_holds_is_refused() {
        let mut read = read_off();
        read.size = (u64::from(u32::MAX) + 1) * 512;
        let test = of_version(VERSION, "the test's UKI");
        let started = Started {
            uki: &test,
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
