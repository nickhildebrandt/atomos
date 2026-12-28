// SPDX-License-Identifier: Apache-2.0

//! A disk of an installation held to the serial its settings name it by
//! (Q-139, V4): found by it among the disks attached ([`found`], waited
//! for by [`crate::attached`] where it is not there yet), or named for it
//! by the front end -- `atomos install --disk
//! <serial>=<path>` -- and held to it by one reading of a disk's serials, so
//! that a disk found and a disk named answer to the same rule.
//!
//! **Where a disk's serial is read.** In udev's links in
//! `/dev/disk/by-id`, each a bus and the `ID_SERIAL` udev made of what it
//! asked the disk -- `ata-CT250MX500SSD1_1904E1E50870`,
//! `nvme-<model>_<serial>`, `scsi-3<identifier>`, `virtio-<serial>`,
//! `usb-<vendor>_<model>_<serial>-0:0` -- where the serial `lsblk` shows
//! is, also of a SATA disk in a USB enclosure; and in what the kernel
//! shows, by the one reader the machine's hardware record reads it by
//! ([`atomos_hardware::serial::shown`]): a virtio disk's own, a SCSI or
//! SATA disk's unit serial number, an `NVMe` controller's, a USB device's
//! -- also where nothing runs udev. Each as udev spells it
//! ([`atomos_hardware::serial::spelled`]), as the record writes it and a
//! settings file names a disk. A link of a scheme that
//! names no serial -- a WWN, an `NVMe` namespace's EUI-64, NGUID or UUID, a
//! volume's UUID -- or a partition's is not read.
//!
//! **A disk named for a serial is held to it** before anything is built or
//! written ([`identified`]), by what each source can prove:
//!
//! - Where the kernel shows the disk's own serial, that serial is the
//!   disk's: the disk is the one named only where it is that serial, and
//!   refused otherwise, naming the path, the serial named, the serial shown
//!   and udev's links -- a typo in `--disk` would otherwise write over
//!   another disk, confirmed by the machine's name alone (Q-422: what is
//!   lost is named before it is lost). A link that ends in the serial named
//!   proves nothing against it: the disk whose serial is `ABC 123` has the
//!   link `ata-<model>_ABC_123`, which ends in `_123` too.
//! - Where the kernel shows none of the disk's own -- nothing, or a USB
//!   bridge's above an enclosure's disk, which udev asks itself -- a link of
//!   udev's that names the serial identifies it, as does the bridge's own
//!   serial where it is the one named.
//! - A disk no source identifies as the one named is installed as `--disk`
//!   names it, the confirmation saying so with every serial the bridge and
//!   udev's links show of it: no reading of a link's name tells a serial
//!   from a model, which udev names a disk without a serial by
//!   (`usb-Generic_Flash_Disk-0:0`). Under `--yes`, where nobody reads the
//!   confirmation, such a disk with a serial of another is refused; one of
//!   which nothing shows any serial -- a file standing for a disk -- is
//!   installed, and said so in the summary.
//!
//! One rule, with nothing to pass it by. This departs from the brief's
//! "where a serial is read and differs, refused" for links and a bridge's
//! serial alone (the coordinator's ruling on the review, 2026-12-24).

use std::path::{Path, PathBuf};

use atomos_hardware::serial::Shown;
use atomos_quantity_notation::{Notation, Stored};

use crate::admission::{Found, Identity};
use crate::error::Error;

/// Where udev names the disks by their serials.
pub const BY_ID: &str = "/dev/disk/by-id";

/// The buses of udev's links that name a disk by the serial it read of it
/// (`60-persistent-storage.rules`): `<bus>-<ID_SERIAL>`, where
/// `ID_SERIAL` is the serial, or ends in `_<serial>`.
const SERIAL_BUSES: [&str; 9] = [
    "ata", "cciss", "ieee1394", "memstick", "mmc", "nvme", "scsi", "usb", "virtio",
];

/// The schemes of an `NVMe` namespace's `nvme-<wwid>` links, which name the
/// namespace by its EUI-64, NGUID or UUID, never by a serial.
const NAMESPACE_IDS: [&str; 3] = ["eui.", "nvme.", "uuid."];

/// Where a disk's serial is read: udev's links and the kernel's directory
/// of each block device, by its numbers.
#[derive(Debug, Clone, Copy)]
pub struct Sources<'a> {
    /// udev's links by serial, `/dev/disk/by-id`.
    pub by_id: &'a Path,
    /// The kernel's block devices by their numbers, `/sys/dev/block`.
    pub devices: &'a Path,
}

impl Sources<'static> {
    /// This machine's.
    #[must_use]
    pub fn this() -> Self {
        Self {
            by_id: Path::new(BY_ID),
            devices: Path::new(crate::install::DEVICES),
        }
    }
}

/// How a disk named for a serial is known to be the one named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Identification {
    /// A source that can prove it names it by the serial named.
    BySerial,
    /// No source identifies it as the one named: installed as `--disk`
    /// names it, and said so with `shown`, what each source shows of it --
    /// nothing, for a file standing for a disk.
    Unidentified {
        /// Each serial shown of it, and where: its USB bridge's, udev's
        /// links.
        shown: Vec<String>,
    },
}

/// Who reads the confirmation that says what each disk is before it is
/// written over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reader {
    /// A person, who confirms by typing the machine's name.
    Person,
    /// Nobody: `atomos install --yes`, and atomos Setup, which asks nobody.
    Nobody,
}

impl Reader {
    /// Who reads the confirmation of an installation `--yes` is given to
    /// (`yes`) or not: nobody, or a person.
    #[must_use]
    pub const fn under_yes(yes: bool) -> Self {
        if yes { Self::Nobody } else { Self::Person }
    }
}

/// The serials of one disk, where each is read.
#[derive(Debug, PartialEq, Eq, Default)]
struct Serials {
    /// The kernel's, written as udev writes it.
    kernel: Option<Shown>,
    /// The names of udev's links by a serial that lead to it, in order.
    links: Vec<String>,
}

/// Whether udev's link `link` in `/dev/disk/by-id` names a disk by the
/// serial `serial`: a link by a serial ([`serial_link`]) whose `ID_SERIAL`
/// is the serial or ends in `_<serial>` -- a USB device's after its
/// instance, `-0:0`, is taken off, an `NVMe` namespace's after its number,
/// `_<nsid>`, which udev links every namespace of a controller by, all of
/// whose serial is the controller's -- or, on `scsi`, is the serial after
/// the one character of its kind, `3` for an NAA identifier (`scsi_id`).
fn names(link: &str, serial: &str) -> bool {
    let Some((bus, id)) = serial_link(link) else {
        return false;
    };
    let ends_in = |id: &str| {
        id == serial
            || id
                .strip_suffix(serial)
                .is_some_and(|before| before.ends_with('_'))
    };
    match bus {
        "usb" => ends_in(without_instance(id)),
        "nvme" => {
            ends_in(id)
                || id
                    .rsplit_once('_')
                    .is_some_and(|(before, nsid)| digits(nsid) && ends_in(before))
        }
        "scsi" => ends_in(id) || id.get(1..) == Some(serial),
        _ => ends_in(id),
    }
}

/// The bus and the `ID_SERIAL` of `link`, where it is one of udev's links
/// by a serial to a whole disk: of one of [`SERIAL_BUSES`], no `NVMe`
/// namespace's link by its identifier ([`NAMESPACE_IDS`]), and no
/// partition's, `<ID_SERIAL>-part<n>`, which leads to another device than
/// its disk.
fn serial_link(link: &str) -> Option<(&str, &str)> {
    let (bus, id) = link.split_once('-')?;
    let by_namespace = bus == "nvme" && NAMESPACE_IDS.iter().any(|ids| id.starts_with(ids));
    let partition = id
        .rsplit_once("-part")
        .is_some_and(|(_, number)| digits(number));
    (SERIAL_BUSES.contains(&bus) && !id.is_empty() && !by_namespace && !partition)
        .then_some((bus, id))
}

/// A USB device's `ID_SERIAL` without its instance, `-<host>:<lun>`, which
/// udev writes after the serial.
fn without_instance(id: &str) -> &str {
    id.rsplit_once('-')
        .filter(|(_, instance)| {
            instance
                .split_once(':')
                .is_some_and(|(host, lun)| digits(host) && digits(lun))
        })
        .map_or(id, |(serial, _)| serial)
}

/// Whether `text` is a number written in decimal digits.
fn digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// The disk whose serial is `serial`, among those attached: the one whole
/// disk a link of udev's in `sources` names by it (`names`), reached as
/// what the link leads to -- none where no link names it, or where udev
/// has made no link by a serial yet. The one rule a disk is found by, at
/// once or as [`crate::attached::found`] waits for it.
///
/// # Errors
///
/// Links that cannot be read, or links that name it leading to two disks
/// -- two namespaces of one `NVMe` controller among them -- each named
/// with its namespace and its size (`path_namespace_and_size`).
pub fn found(serial: &str, sources: &Sources<'_>) -> Result<Option<PathBuf>, Error> {
    let by_id = sources.by_id;
    let entries = match std::fs::read_dir(by_id) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(Error::because(
                format!(
                    "{} cannot be read, so no disk is found by its serial",
                    by_id.display()
                ),
                error,
            ));
        }
    };
    let mut found: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .filter(|entry| names(&entry.file_name().to_string_lossy(), serial))
        .filter_map(|entry| entry.path().canonicalize().ok())
        .collect();
    found.sort();
    found.dedup();
    match found.as_slice() {
        [] => Ok(None),
        [one] => Ok(Some(one.clone())),
        more => Err(Error::new(format!(
            "{} disks have the serial {serial}: {} -- a settings file names a disk by its serial \
             alone, so nothing has been written",
            more.len(),
            more.iter()
                .map(|path| path_namespace_and_size(path, sources))
                .collect::<Vec<_>>()
                .join(", ")
        ))),
    }
}

/// The disk at `disk` as a refusal names it: its path, its namespace
/// ([`atomos_hardware::serial::namespace`]) and its size, read in the
/// kernel's directory of the device of its name under `sources` -- or that
/// neither is shown.
fn path_namespace_and_size(disk: &Path, sources: &Sources<'_>) -> String {
    let sys = disk.file_name().and_then(|name| {
        std::fs::read_dir(sources.devices)
            .ok()?
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .find(|device| {
                device
                    .canonicalize()
                    .is_ok_and(|real| real.file_name() == Some(name))
            })
    });
    let namespace = sys
        .as_deref()
        .and_then(|sys| atomos_hardware::serial::namespace(sys).ok().flatten())
        .map_or_else(
            || "no namespace".to_owned(),
            |namespace| format!("namespace {namespace}"),
        );
    let size = sys
        .as_deref()
        .and_then(|sys| std::fs::read_to_string(sys.join("size")).ok())
        .and_then(|sectors| sectors.trim().parse::<u64>().ok())
        .map_or_else(
            || "its size not shown".to_owned(),
            |sectors| {
                format!(
                    "of {}",
                    Stored(sectors.saturating_mul(512)).written(&Notation::ENGLISH)
                )
            },
        );
    format!("{} ({namespace}, {size})", disk.display())
}

/// The disk `found`, named for the serial `serial`, held to it by its
/// serials in `sources` (`serials_of`), the confirmation read by
/// `reader`: the module's rule.
///
/// # Errors
///
/// A disk the kernel shows another serial of as its own; or, where nobody
/// reads the confirmation, one no source identifies as the one named and
/// of which a serial shows: said with the path, the serials and where each
/// is read, and that nothing has been written.
pub fn identified(
    serial: &str,
    found: &Found,
    sources: &Sources<'_>,
    reader: Reader,
) -> Result<Identification, Error> {
    judged(
        (serial, reader),
        (found.path(), sources.by_id),
        &serials_of(found, sources),
    )
}

/// The serials of the disk `found`, from `sources`: the kernel's where it
/// is a block device, and the name of every link of udev's by a serial
/// ([`serial_link`]) that leads to what it is.
fn serials_of(found: &Found, sources: &Sources<'_>) -> Serials {
    let identity = found.identity();
    let kernel = match identity {
        Identity::Device(device) => atomos_hardware::serial::shown(&sources.devices.join(format!(
            "{}:{}",
            atomos_syscall::fs::major(device),
            atomos_syscall::fs::minor(device)
        )))
        .ok()
        .flatten(),
        Identity::Node(..) => None,
    };
    let mut links: Vec<String> = std::fs::read_dir(sources.by_id)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| serial_link(name).is_some())
        .filter(|name| {
            Found::opened(
                &sources.by_id.join(name),
                atomos_syscall::fs::OFlags::empty(),
            )
            .ok()
            .flatten()
            .is_some_and(|there| there.identity() == identity)
        })
        .collect();
    links.sort();
    Serials { kernel, links }
}

/// The disk at `at`, named for `serial`, judged by its `serials`, udev's
/// links read in `by_id`, the confirmation read by `reader`:
/// [`identified`]'s rule.
fn judged(
    (serial, reader): (&str, Reader),
    (at, by_id): (&Path, &Path),
    serials: &Serials,
) -> Result<Identification, Error> {
    let links = (!serials.links.is_empty()).then(|| {
        format!(
            "udev names it {} in {}",
            serials.links.join(", "),
            by_id.display()
        )
    });
    let bridge = match &serials.kernel {
        Some(Shown::Disk(own)) if own == serial => return Ok(Identification::BySerial),
        Some(Shown::Disk(own)) => {
            return Err(Error::new(format!(
                "{} is not the disk whose serial is {serial}: the kernel shows the serial \
                 {own}{} -- and nothing has been written: name the disk whose serial is {serial}, \
                 or name this one in the settings by its own serial",
                at.display(),
                links.map_or_default(|links| format!(", and {links}"))
            )));
        }
        Some(Shown::Bridge(bridge)) => Some(bridge),
        None => None,
    };
    if bridge.is_some_and(|bridge| bridge == serial)
        || serials.links.iter().any(|link| names(link, serial))
    {
        return Ok(Identification::BySerial);
    }
    let shown: Vec<String> = bridge
        .map(|bridge| format!("its USB bridge shows the serial {bridge}"))
        .into_iter()
        .chain(links)
        .collect();
    if reader == Reader::Nobody && !shown.is_empty() {
        return Err(Error::new(format!(
            "{} is not shown to be the disk whose serial is {serial} -- {} -- and under --yes \
             nobody reads that before it is written over, so nothing has been written: name the \
             disk whose serial is {serial}, confirm this one by the machine's name without \
             --yes, or name it in the settings by its own serial",
            at.display(),
            shown.join("; ")
        )));
    }
    Ok(Identification::Unidentified { shown })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_hardware::serial::Shown;

    use super::{
        Identification, Reader, Serials, Sources, found, identified, judged, names, serials_of,
    };
    use crate::admission::Found;

    #[test]
    fn a_link_names_the_serial_its_bus_writes_last_and_no_other() {
        // Partition over udev's by-id grammar (60-persistent-storage.rules):
        // `<bus>-<ID_SERIAL>`, the serial last after `_`, or alone on
        // virtio, or after its kind's character on SCSI; a USB device's
        // instance after it. The oracle is the grammar.
        for link in [
            "ata-CT250MX500SSD1_1904E1E50870",
            "nvme-Samsung_SSD_980_PRO_1TB_1904E1E50870",
            "scsi-SATA_CT250MX500SSD1_1904E1E50870",
            "scsi-31904E1E50870",
            "usb-SanDisk_Cruzer_Blade_1904E1E50870-0:0",
            "usb-SanDisk_Cruzer_Blade_1904E1E50870",
            "virtio-1904E1E50870",
            "mmc-SD32G_1904E1E50870",
            "ata-Disk-partner_1904E1E50870",
            "nvme-Samsung_SSD_980_PRO_1TB_1904E1E50870_2",
        ] {
            assert!(names(link, "1904E1E50870"), "{link}");
        }
        for (link, why) in [
            ("ata-CT250MX500SSD1_1904E1E50870-part1", "a partition's"),
            ("virtio-1904E1E50870-part12", "a partition's"),
            (
                "ata-CT250MX500SSD1_X1904E1E50870",
                "another serial ending in it",
            ),
            (
                "ata-CT250MX500SSD1_1904E1E50870X",
                "another serial beginning with it",
            ),
            ("ata-31904E1E50870", "a kind's character on no SCSI link"),
            (
                "ata-CT250MX500SSD1_1904E1E50870_2",
                "a namespace's number on no NVMe link",
            ),
            (
                "nvme-Samsung_1904E1E50870_x",
                "no namespace's number after it",
            ),
            ("wwn-1904E1E50870", "a WWN, no serial"),
            ("nvme-eui.1904E1E50870", "a namespace's EUI-64"),
            ("nvme-uuid.1904E1E50870", "a namespace's UUID"),
            ("nvme-nvme.1904E1E50870", "a namespace's NGUID"),
            ("lvm-pv-uuid-1904E1E50870", "a volume's UUID"),
            ("usb-SanDisk_1904E1E50870-0:x", "no instance after it"),
            ("usb-SanDisk_1904E1E50870-:0", "no instance after it"),
            ("ata-", "nothing on its bus"),
            ("1904E1E50870", "no bus"),
        ] {
            assert!(!names(link, "1904E1E50870"), "{link}: {why}");
        }
    }

    /// Verifies: REQ-STORAGE-348. Technique: example. Oracle: specification.
    #[test]
    fn two_namespaces_of_one_serial_are_refused_each_by_its_namespace_and_size() {
        // Requirement: where two disks answer one serial, the refusal names
        // both, each with its namespace and size (the coordinator's ruling
        // of 2026-12-27, option B). Technique: example -- an `NVMe`
        // controller of two namespaces, which udev links as
        // `nvme-<model>_<serial>` (the first) and `nvme-<model>_<serial>_<nsid>`
        // (each); then one namespace alone, found by its serial. Oracle:
        // systemd 257.13's 60-persistent-storage.rules and the kernel's
        // `nsid` and `size`.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let (by_id, devices) = (at.join("by-id"), at.join("dev-block"));
        for made in [&by_id, &devices, &at.join("dev")] {
            std::fs::create_dir_all(made).expect("made");
        }
        let namespace = |name: &str, number: &str, sectors: &str, numbers: &str| {
            let sys = at.join("sys/nvme0").join(name);
            std::fs::create_dir_all(&sys).expect("made");
            std::fs::write(sys.join("nsid"), format!("{number}\n")).expect("written");
            std::fs::write(sys.join("size"), format!("{sectors}\n")).expect("written");
            std::os::unix::fs::symlink(&sys, devices.join(numbers)).expect("a link");
            let node = at.join("dev").join(name);
            std::fs::write(&node, b"").expect("written");
            node.canonicalize().expect("there")
        };
        let first = namespace("nvme0n1", "1", "1953525168", "259:0");
        let second = namespace("nvme0n2", "2", "976773168", "259:1");
        for (link, to) in [
            ("nvme-Samsung_SSD_980_S64P", &first),
            ("nvme-Samsung_SSD_980_S64P_1", &first),
            ("nvme-Samsung_SSD_980_S64P_2", &second),
        ] {
            std::os::unix::fs::symlink(to, by_id.join(link)).expect("a link");
        }
        let sources = Sources {
            by_id: &by_id,
            devices: &devices,
        };
        let two = found("S64P", &sources).expect_err("two namespaces");
        assert_eq!(
            two.to_string(),
            format!(
                "2 disks have the serial S64P: {} (namespace 1, of 1.0\u{a0}TB), {} (namespace 2, of \
                 500\u{a0}GB) -- a settings file names a disk by its serial alone, so nothing has \
                 been written",
                first.display(),
                second.display()
            )
        );
        std::fs::remove_file(by_id.join("nvme-Samsung_SSD_980_S64P_2")).expect("removed");
        assert_eq!(found("S64P", &sources).expect("one"), Some(first));
    }

    #[test]
    fn a_disk_is_found_by_the_one_link_naming_its_serial() {
        // Partition of discovery: one disk with the serial (by two links,
        // one disk), none, two, no links yet, and links that cannot be
        // read. Oracle: udev's links as `60-persistent-storage.rules`
        // names them.
        let directory = tempfile::tempdir().expect("a directory");
        let by_id = directory.path().join("by-id");
        let sources = Sources {
            by_id: &by_id,
            devices: directory.path(),
        };
        assert_eq!(found("S1", &sources).expect("no links yet"), None);
        std::fs::create_dir(&by_id).expect("made");
        let disk = |name: &str| {
            let at = directory.path().join(name);
            std::fs::write(&at, b"").expect("written");
            at.canonicalize().expect("there")
        };
        let (sdb, sdc) = (disk("sdb"), disk("sdc"));
        for (link, to) in [
            ("ata-CT250_S1", &sdb),
            ("usb-ASMT_2115_S1-0:0", &sdb),
            ("ata-CT250_S1-part1", &sdc),
            ("ata-CT250_S2", &sdc),
            ("virtio-S3", &sdb),
            ("virtio-S3X", &sdc),
        ] {
            std::os::unix::fs::symlink(to, by_id.join(link)).expect("a link");
        }
        assert_eq!(found("S1", &sources).expect("found"), Some(sdb.clone()));
        assert_eq!(found("S3", &sources).expect("found"), Some(sdb.clone()));
        assert_eq!(found("S9", &sources).expect("none"), None);
        // A link whose disk is gone leads to none.
        std::os::unix::fs::symlink(directory.path().join("gone"), by_id.join("ata-Gone_S5"))
            .expect("a link");
        assert_eq!(found("S5", &sources).expect("gone"), None);
        std::os::unix::fs::symlink(&sdc, by_id.join("scsi-0QEMU_S1")).expect("a link");
        let two = found("S1", &sources).expect_err("two");
        assert_eq!(
            two.to_string(),
            format!(
                "2 disks have the serial S1: {} (no namespace, its size not shown), {} (no \
                 namespace, its size not shown) -- a settings file names a disk by its serial \
                 alone, so nothing has been written",
                sdb.display(),
                sdc.display()
            )
        );
        let file = directory.path().join("a-file");
        std::fs::write(&file, b"").expect("written");
        let unread = found(
            "S1",
            &Sources {
                by_id: &file,
                devices: directory.path(),
            },
        )
        .expect_err("no directory");
        assert!(
            atomos_error::said(&unread).starts_with(&format!(
                "{} cannot be read, so no disk is found by its serial",
                file.display()
            )),
            "{}",
            atomos_error::said(&unread)
        );
    }

    #[test]
    fn a_disk_named_for_a_serial_is_known_by_it_refused_by_another_and_said_by_none() {
        // The rule (archreview-r19 R19-7; the coordinator's ruling of
        // 2026-12-24), its first case: the kernel shows the disk's own
        // serial, which decides -- the one named, or another, where no link
        // proves it otherwise (`ABC 123` and its link ending in `_123`
        // among them). The oracle is the rule and its exact words.
        let at = (Path::new("/dev/sdb"), Path::new("/dev/disk/by-id"));
        let serials = |kernel: Option<Shown>, links: &[&str]| Serials {
            kernel,
            links: links.iter().map(|link| (*link).to_owned()).collect(),
        };
        let own = |serial: &str| Some(Shown::Disk(serial.to_owned()));
        let judge = |named, reader, read: &Serials| judged((named, reader), at, read);
        // 1. The kernel's own serial decides.
        for reader in [Reader::Person, Reader::Nobody] {
            assert_eq!(
                judge("S1", reader, &serials(own("S1"), &["usb-ASMT_X-0:0"])).expect("its own"),
                Identification::BySerial
            );
        }
        for (named, kernel, links, said) in [
            ("S1", "S2", &[][..], String::new()),
            (
                "123",
                "ABC_123",
                &["ata-M_ABC_123"][..],
                ", and udev names it ata-M_ABC_123 in /dev/disk/by-id".to_owned(),
            ),
            (
                "S1",
                "S2",
                &["ata-CT250_S1", "usb-ASMT_S2-0:0"][..],
                ", and udev names it ata-CT250_S1, usb-ASMT_S2-0:0 in /dev/disk/by-id".to_owned(),
            ),
        ] {
            let refused =
                judge(named, Reader::Person, &serials(own(kernel), links)).expect_err("another");
            assert_eq!(
                refused.to_string(),
                format!(
                    "/dev/sdb is not the disk whose serial is {named}: the kernel shows the \
                     serial {kernel}{said} -- and nothing has been written: name the disk whose \
                     serial is {named}, or name this one in the settings by its own serial"
                )
            );
        }
    }

    #[test]
    fn a_disk_without_a_serial_of_its_own_is_known_by_a_link_and_said_or_refused_by_its_reader() {
        // The rule's cases where the kernel shows no serial of the disk's
        // own (the coordinator's ruling of 2026-12-24): a link or the
        // bridge names it; no source identifies it, said to a person with
        // what shows; and under --yes, refused where a serial shows. The
        // oracle is the rule and its exact words.
        let at = (Path::new("/dev/sdb"), Path::new("/dev/disk/by-id"));
        let serials = |kernel: Option<Shown>, links: &[&str]| Serials {
            kernel,
            links: links.iter().map(|link| (*link).to_owned()).collect(),
        };
        let bridge = |serial: &str| Some(Shown::Bridge(serial.to_owned()));
        let judge = |named, reader, read: &Serials| judged((named, reader), at, read);
        // 2. None of its own: a link naming it, or the bridge's serial.
        for (kernel, links) in [
            (None, &["ata-CT250_S1"][..]),
            (bridge("0000"), &["ata-CT250_S1", "usb-ASMT_0000-0:0"][..]),
            (bridge("S1"), &[][..]),
        ] {
            for reader in [Reader::Person, Reader::Nobody] {
                assert_eq!(
                    judge("S1", reader, &serials(kernel.clone(), links)).expect("known"),
                    Identification::BySerial,
                    "{kernel:?} {links:?}"
                );
            }
        }
        // 3. No source identifies it: said to a person with what shows.
        for (kernel, links, shown) in [
            (None, &[][..], Vec::new()),
            (
                None,
                &["usb-Generic_Flash_Disk-0:0"][..],
                vec!["udev names it usb-Generic_Flash_Disk-0:0 in /dev/disk/by-id"],
            ),
            (
                bridge("0000"),
                &["ata-CT250_S2"][..],
                vec![
                    "its USB bridge shows the serial 0000",
                    "udev names it ata-CT250_S2 in /dev/disk/by-id",
                ],
            ),
        ] {
            assert_eq!(
                judge("S1", Reader::Person, &serials(kernel, links)).expect("unidentified"),
                Identification::Unidentified {
                    shown: shown.into_iter().map(str::to_owned).collect()
                }
            );
        }
        // 4. Under --yes, where a serial shows, refused; where none does,
        // installed and said in the summary.
        assert_eq!(
            judge("S1", Reader::Nobody, &serials(None, &[])).expect("unidentified"),
            Identification::Unidentified { shown: Vec::new() }
        );
        for (kernel, links, shown) in [
            (
                None,
                &["ata-CT250_S2"][..],
                "udev names it ata-CT250_S2 in /dev/disk/by-id",
            ),
            (
                bridge("0000"),
                &[][..],
                "its USB bridge shows the serial 0000",
            ),
        ] {
            let refused = judge("S1", Reader::Nobody, &serials(kernel, links)).expect_err("unread");
            assert_eq!(
                refused.to_string(),
                format!(
                    "/dev/sdb is not shown to be the disk whose serial is S1 -- {shown} -- and \
                     under --yes nobody reads that before it is written over, so nothing has \
                     been written: name the disk whose serial is S1, confirm this one by the \
                     machine's name without --yes, or name it in the settings by its own serial"
                )
            );
        }
    }

    #[test]
    fn what_is_read_of_a_disk_is_the_kernel_s_serial_and_its_own_links_by_serial() {
        // What `identified` reads, from the sources handed to it: of a file
        // standing for a disk, only the links by a serial that lead to it --
        // never a partition's, a WWN's, one leading elsewhere or nowhere --
        // and no kernel's serial, which it has none of; of a block device,
        // the kernel's under its numbers too.
        let directory = tempfile::tempdir().expect("a directory");
        let by_id = directory.path().join("by-id");
        let devices = directory.path().join("devices");
        std::fs::create_dir_all(&by_id).expect("made");
        let sources = Sources {
            by_id: &by_id,
            devices: &devices,
        };
        let stand_in = directory.path().join("box.raw");
        std::fs::write(&stand_in, b"").expect("written");
        let other = directory.path().join("other.raw");
        std::fs::write(&other, b"").expect("written");
        let found = Found::at(&stand_in).expect("found");
        assert_eq!(serials_of(&found, &sources), Serials::default());
        assert_eq!(
            identified("S1", &found, &sources, Reader::Nobody).expect("admitted"),
            Identification::Unidentified { shown: Vec::new() }
        );
        for (link, to) in [
            ("ata-CT250_S1", &stand_in),
            ("wwn-0x5001", &stand_in),
            ("ata-CT250_S9-part1", &stand_in),
            ("ata-CT250_S2", &other),
        ] {
            std::os::unix::fs::symlink(to, by_id.join(link)).expect("a link");
        }
        std::os::unix::fs::symlink(directory.path().join("gone"), by_id.join("ata-gone_S3"))
            .expect("a link");
        assert_eq!(
            serials_of(&found, &sources),
            Serials {
                kernel: None,
                links: vec!["ata-CT250_S1".to_owned()],
            }
        );
        assert_eq!(
            identified("S1", &found, &sources, Reader::Nobody).expect("known"),
            Identification::BySerial
        );
        assert_eq!(
            identified("S2", &found, &sources, Reader::Person).expect("said"),
            Identification::Unidentified {
                shown: vec![format!("udev names it ata-CT250_S1 in {}", by_id.display())]
            }
        );
        // A block device: the kernel's serial under its numbers, as udev
        // writes it, and a link of udev's that leads to it. Every machine
        // the tests run on has a block device the kernel names.
        let disk = atomos_testkit::disks::a_disk_of_this_machine()
            .expect("a block device of this machine, which every test machine has");
        let device = Found::at(&disk).expect("found");
        let crate::admission::Identity::Device(numbers) = device.identity() else {
            panic!("{} is a block device", disk.display());
        };
        let under = devices.join(format!(
            "{}:{}",
            atomos_syscall::fs::major(numbers),
            atomos_syscall::fs::minor(numbers)
        ));
        std::fs::create_dir_all(&under).expect("made");
        std::fs::write(under.join("serial"), " DISK  B \n").expect("written");
        std::os::unix::fs::symlink(&disk, by_id.join("virtio-DISK_B")).expect("a link");
        assert_eq!(
            serials_of(&device, &sources),
            Serials {
                kernel: Some(Shown::Disk("DISK_B".to_owned())),
                links: vec!["virtio-DISK_B".to_owned()],
            }
        );
        assert_eq!(
            identified("DISK_B", &device, &sources, Reader::Nobody).expect("known"),
            Identification::BySerial
        );
        let refused = identified("DISK_A", &device, &sources, Reader::Person).expect_err("another");
        assert_eq!(
            refused.to_string(),
            format!(
                "{} is not the disk whose serial is DISK_A: the kernel shows the serial DISK_B, \
                 and udev names it virtio-DISK_B in {} -- and nothing has been written: name the \
                 disk whose serial is DISK_A, or name this one in the settings by its own serial",
                disk.display(),
                by_id.display()
            )
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        #[test]
        fn a_serial_udev_writes_is_named_by_its_link_on_every_bus_and_by_no_longer_one(
            read in "\\PC{0,24}",
            model in "[A-Za-z0-9_ -]{0,24}",
            extra in "[A-Za-z0-9]{1,4}",
        ) {
            // Property over udev's grammar (oracle: 60-persistent-storage.rules
            // and replace_whitespace/replace_chars): whatever the disk
            // reports, the serial udev writes of it is written the same
            // however often it is written again, named by the link udev
            // makes of it on every bus, and never named by a link to a
            // serial that only begins with it.
            let serial = atomos_hardware::serial::spelled(read.as_bytes());
            proptest::prop_assert_eq!(
                atomos_hardware::serial::spelled(serial.as_bytes()),
                serial.clone()
            );
            // A serial udev would read as a partition's link is none a
            // disk reports.
            proptest::prop_assume!(!serial.is_empty() && !serial.contains("-part"));
            let model = atomos_hardware::serial::spelled(model.as_bytes());
            for link in [
                format!("ata-{model}_{serial}"),
                format!("nvme-{model}_{serial}"),
                format!("usb-{model}_{serial}-0:0"),
                format!("virtio-{serial}"),
            ] {
                proptest::prop_assert!(names(&link, &serial), "{}", link);
            }
            let longer = format!("ata-{model}_{serial}{extra}");
            proptest::prop_assert!(!names(&longer, &serial), "{}", longer);
        }
    }

    #[test]
    fn the_confirmation_is_read_by_a_person_but_under_yes() {
        // Partition over `--yes`: given, nobody reads the confirmation;
        // not given, a person types the machine's name.
        assert_eq!(Reader::under_yes(true), Reader::Nobody);
        assert_eq!(Reader::under_yes(false), Reader::Person);
    }

    #[test]
    fn this_machine_s_sources_are_udev_s_links_and_the_kernel_s_devices() {
        let sources = Sources::this();
        assert_eq!(sources.by_id, Path::new("/dev/disk/by-id"));
        assert_eq!(sources.devices, Path::new("/sys/dev/block"));
    }
}
