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
//! -- also where nothing runs udev. Each as udev spells it on the disk's
//! own way into its link ([`atomos_hardware::serial::spelled`] by its
//! [`atomos_hardware::serial::Rule`]), as the record writes it and a
//! settings file names a disk. A link of a scheme that names no serial --
//! a WWN, an `NVMe` namespace's EUI-64, NGUID or UUID, a volume's UUID --
//! is not read, nor a link that leads to a partition, which its name does
//! not tell from a disk's whose serial ends in `-part<n>`.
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

use std::collections::BTreeMap;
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
    /// A person, who reads what is said of each disk -- one no serial
    /// identifies among them -- before typing the word each erasure's
    /// question names ([`crate::erasure`]).
    Person,
    /// Nobody: `atomos install --yes`; and atomos Setup, whose person at
    /// the console confirms an erasure alone, never which disk a serial
    /// names, so that a disk shown with another serial is refused there
    /// (amended 2026-12-30, after the coordinator's ruling 3 of 2026-12-29
    /// 17:55 and his ruling of that evening: Setup asks before it erases).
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
    /// The serial its label shows, page 0x80's, where the kernel shows one
    /// ([`atomos_hardware::serial::label`]).
    label: Option<String>,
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
/// by a serial: of one of [`SERIAL_BUSES`], and no `NVMe` namespace's link
/// by its identifier ([`NAMESPACE_IDS`]). A partition's,
/// `<ID_SERIAL>-part<n>`, is told by what it leads to ([`partition`]),
/// never by its name, which is a disk's whose serial ends so.
fn serial_link(link: &str) -> Option<(&str, &str)> {
    let (bus, id) = link.split_once('-')?;
    let by_namespace = bus == "nvme" && NAMESPACE_IDS.iter().any(|ids| id.starts_with(ids));
    (SERIAL_BUSES.contains(&bus) && !id.is_empty() && !by_namespace).then_some((bus, id))
}

/// Whether `disk` -- what a link of udev's leads to -- is a partition: a
/// block device whose directory under `sources`, by its numbers, has a
/// `partition` (`Documentation/ABI/stable/sysfs-block`).
fn partition(disk: &Path, sources: &Sources<'_>) -> bool {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
    std::fs::metadata(disk).is_ok_and(|metadata| {
        metadata.file_type().is_block_device()
            && sources
                .devices
                .join(format!(
                    "{}:{}",
                    atomos_syscall::fs::major(metadata.rdev()),
                    atomos_syscall::fs::minor(metadata.rdev())
                ))
                .join("partition")
                .exists()
    })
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
/// what the link leads to, a partition passed over (its directory of the
/// kernel's says `partition`), and so is a directory -- udev's of a link
/// whose serial holds a slash, `virtio-SP/V4`, which names no disk -- none
/// where no link names it, or where udev has made no link by a serial
/// yet. The one rule a disk is found
/// by, at once or as [`crate::attached::found`] waits for it.
///
/// # Errors
///
/// Links that cannot be read, or links that name it leading to two disks
/// -- two namespaces of one `NVMe` controller among them -- each named
/// with its namespace and its size (`path_namespace_and_size`).
pub fn found(serial: &str, sources: &Sources<'_>) -> Result<Option<PathBuf>, Error> {
    let found: Vec<PathBuf> = led_to(sources, |link| names(link, serial))?
        .into_keys()
        .collect();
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

/// Every disk attached that a link of udev's in `sources` names by a
/// serial ([`serial_link`]), in order, each with the names of those links
/// that lead to it, in order: every disk a settings file can name -- found
/// by the one rule [`found`] finds a disk by, a partition and a directory
/// passed over.
///
/// # Errors
///
/// Links that cannot be read.
pub(crate) fn linked(sources: &Sources<'_>) -> Result<BTreeMap<PathBuf, Vec<String>>, Error> {
    led_to(sources, |link| serial_link(link).is_some())
}

/// The whole disks the links of udev's in `sources` that `chosen` takes
/// lead to, each with the names of those links, in order -- what a link
/// leads to that is a partition (its directory of the kernel's says
/// `partition`) or a directory passed over: none where udev has made no
/// link by a serial yet.
///
/// # Errors
///
/// Links that cannot be read.
fn led_to(
    sources: &Sources<'_>,
    chosen: impl Fn(&str) -> bool,
) -> Result<BTreeMap<PathBuf, Vec<String>>, Error> {
    let by_id = sources.by_id;
    let entries = match std::fs::read_dir(by_id) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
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
    let mut led: BTreeMap<PathBuf, Vec<String>> = BTreeMap::new();
    for entry in entries.filter_map(Result::ok) {
        let link = entry.file_name().to_string_lossy().into_owned();
        if !chosen(&link) {
            continue;
        }
        if let Ok(disk) = entry.path().canonicalize()
            && !disk.is_dir()
            && !partition(&disk, sources)
        {
            led.entry(disk).or_default().push(link);
        }
    }
    for links in led.values_mut() {
        links.sort();
    }
    Ok(led)
}

/// The kernel's directory of the disk at `disk`, by the numbers under
/// `sources` that lead to the directory of its name: none where none does
/// -- a file standing for a disk.
pub(crate) fn kernel_directory(disk: &Path, sources: &Sources<'_>) -> Option<PathBuf> {
    let name = disk.file_name()?;
    std::fs::read_dir(sources.devices)
        .ok()?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .find(|device| {
            device
                .canonicalize()
                .is_ok_and(|real| real.file_name() == Some(name))
        })
}

/// The disk at `disk` as a refusal names it: its path, its namespace
/// ([`atomos_hardware::serial::namespace`]) and its size, read in the
/// kernel's directory of the device of its name under `sources` -- or that
/// neither is shown.
fn path_namespace_and_size(disk: &Path, sources: &Sources<'_>) -> String {
    let sys = kernel_directory(disk, sources);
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
    let (kernel, label) = match identity {
        Identity::Device(device) => {
            let sys = sources.devices.join(format!(
                "{}:{}",
                atomos_syscall::fs::major(device),
                atomos_syscall::fs::minor(device)
            ));
            (
                atomos_hardware::serial::shown(&sys).ok().flatten(),
                atomos_hardware::serial::label(&sys),
            )
        }
        Identity::Node(..) => (None, None),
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
    Serials {
        kernel,
        links,
        label,
    }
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
            if serials.label.as_deref() == Some(serial) {
                return Err(renamed_from(serial, &at.display().to_string(), own));
            }
            return Err(Error::new(format!(
                "{} is not the disk whose serial is {serial}: the kernel shows the serial \
                 {own}{}{} -- and nothing has been written: name the disk whose serial is \
                 {serial}, or name this one in the settings by its own serial",
                at.display(),
                labelled(own, serials.label.as_deref()),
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

/// The serial `own` a disk is named by, with its label's `label` beside it
/// where the two differ, for a person: a SCSI disk `scsi_id` names by page
/// 0x83 shows page 0x80's on its label.
fn labelled(own: &str, label: Option<&str>) -> String {
    label
        .filter(|label| *label != own)
        .map_or_default(|label| format!(" (its label's {label})"))
}

/// The refusal of `serial`, the serial the label of the disk `disk` shows,
/// which udev and atomos name `own`: the settings name it in another form,
/// said with the form it is named by (decision 0082: no compatibility).
fn renamed_from(serial: &str, disk: &str, own: &str) -> Error {
    Error::new(format!(
        "the disk named {serial} is {disk}, whose label shows that serial, but udev and atomos \
         name it {own} -- the identifier `scsi_id` reads of it first, as its link in \
         /dev/disk/by-id shows (roadmap M19.67) -- so nothing has been written: name it {own} \
         in the settings"
    ))
}

/// A disk attached whose label shows the serial `serial` and that udev and
/// atomos name otherwise, as `sources` show it: the refusal that says the
/// name, before a disk named in the old form is waited for in vain --
/// none where no disk's label shows it.
#[must_use]
pub fn renamed(serial: &str, sources: &Sources<'_>) -> Option<Error> {
    std::fs::read_dir(sources.devices)
        .ok()?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|sys| !sys.join("partition").exists())
        .filter(|sys| atomos_hardware::serial::label(sys).as_deref() == Some(serial))
        .find_map(
            |sys| match atomos_hardware::serial::shown(&sys).ok().flatten() {
                Some(Shown::Disk(own)) if own != serial => {
                    let disk = sys
                        .canonicalize()
                        .ok()
                        .and_then(|real| {
                            real.file_name()
                                .map(|name| name.to_string_lossy().into_owned())
                        })
                        .map_or_else(|| sys.display().to_string(), |name| format!("/dev/{name}"));
                    Some(renamed_from(serial, &disk, &own))
                }
                _ => None,
            },
        )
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
        // A directory udev made of a link whose serial holds a slash,
        // `virtio-S1/V4` (rules line 58), names no disk S1.
        std::fs::create_dir_all(by_id.join("virtio-S1").join("V4")).expect("made");
        assert_eq!(found("S1", &sources).expect("found"), Some(sdb.clone()));
        std::fs::remove_dir(by_id.join("virtio-S1").join("V4")).expect("removed");
        std::fs::remove_dir(by_id.join("virtio-S1")).expect("removed");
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
            label: None,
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
        // A SAS disk named by its NAA (roadmap M19.67): its label's serial
        // said beside it; and named by its label's serial, the old form,
        // refused with the name it has.
        let sas = Serials {
            kernel: own("5000c50015ea71ac"),
            links: Vec::new(),
            label: Some("ZC1A2B3C".to_owned()),
        };
        assert_eq!(
            judge("S1", Reader::Person, &sas)
                .expect_err("another")
                .to_string(),
            "/dev/sdb is not the disk whose serial is S1: the kernel shows the serial \
             5000c50015ea71ac (its label's ZC1A2B3C) -- and nothing has been written: name the \
             disk whose serial is S1, or name this one in the settings by its own serial"
        );
        assert_eq!(
            judge("ZC1A2B3C", Reader::Person, &sas)
                .expect_err("its old form")
                .to_string(),
            "the disk named ZC1A2B3C is /dev/sdb, whose label shows that serial, but udev and \
             atomos name it 5000c50015ea71ac -- the identifier `scsi_id` reads of it first, as \
             its link in /dev/disk/by-id shows (roadmap M19.67) -- so nothing has been written: \
             name it 5000c50015ea71ac in the settings"
        );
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
            label: None,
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
        // A partition of it is another device, which its link leads to.
        let partition = directory.path().join("box.raw1");
        std::fs::write(&partition, b"").expect("written");
        let found = Found::at(&stand_in).expect("found");
        assert_eq!(serials_of(&found, &sources), Serials::default());
        assert_eq!(
            identified("S1", &found, &sources, Reader::Nobody).expect("admitted"),
            Identification::Unidentified { shown: Vec::new() }
        );
        for (link, to) in [
            ("ata-CT250_S1", &stand_in),
            ("wwn-0x5001", &stand_in),
            ("ata-CT250_S1-part1", &partition),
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
                label: None,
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
                label: None,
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
            use atomos_hardware::serial::{Rule, spelled};
            let Some(serial) = spelled(read.as_bytes(), Rule::Ata) else {
                return Ok(());
            };
            proptest::prop_assert_eq!(spelled(serial.as_bytes(), Rule::Ata), Some(serial.clone()));
            let model = spelled(model.as_bytes(), Rule::Ata).unwrap_or_default();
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

    /// systemd 257.13's naming of a disk's links in `/dev/disk/by-id`,
    /// transcribed from its C function by function, step by step as the
    /// rules run them -- the oracle the reader's composition of the same
    /// steps ([`atomos_hardware::serial::spelled`]) is held to. Each item
    /// names its source in the Debian archive's `systemd_257.13.orig.tar.gz`.
    mod udev {
        /// `WHITESPACE` (`src/basic/string-util.h` line 14).
        const WHITESPACE: &[u8] = b" \t\n\r";

        /// C's `isspace` in the C locale.
        fn isspace(byte: u8) -> bool {
            matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
        }

        /// `str` as C reads it: up to its NUL.
        fn string(str: &[u8]) -> &[u8] {
            str.split(|byte| *byte == 0).next().unwrap_or_default()
        }

        /// `udev_replace_whitespace` (`src/shared/udev-util.c` line 300).
        pub(super) fn replace_whitespace(str: &[u8]) -> Vec<u8> {
            let str = string(str);
            let mut i = str
                .iter()
                .position(|byte| !WHITESPACE.contains(byte))
                .unwrap_or(str.len());
            let mut to = Vec::new();
            let mut is_space = false;
            while i < str.len() {
                if isspace(str[i]) {
                    is_space = true;
                } else {
                    if is_space {
                        to.push(b'_');
                        is_space = false;
                    }
                    to.push(str[i]);
                }
                i += 1;
            }
            to
        }

        /// `utf8_encoded_expected_len` (`src/basic/utf8.c` line 48).
        fn expected_len(c: u8) -> usize {
            match c {
                0..0x80 => 1,
                _ if c & 0xe0 == 0xc0 => 2,
                _ if c & 0xf0 == 0xe0 => 3,
                _ if c & 0xf8 == 0xf0 => 4,
                _ if c & 0xfc == 0xf8 => 5,
                _ if c & 0xfe == 0xfc => 6,
                _ => 0,
            }
        }

        /// `utf8_unichar_to_encoded_len` (`src/basic/utf8.c` line 512).
        fn encoded_len(unichar: u32) -> usize {
            match unichar {
                0..0x80 => 1,
                0x80..0x800 => 2,
                0x800..0x1_0000 => 3,
                0x1_0000..0x20_0000 => 4,
                0x20_0000..0x400_0000 => 5,
                _ => 6,
            }
        }

        /// `unichar_is_valid` (`src/basic/utf8.c` line 21).
        fn unichar_is_valid(ch: u32) -> bool {
            ch < 0x11_0000
                && ch & 0xffff_f800 != 0xd800
                && !(0xfdd0..=0xfdef).contains(&ch)
                && ch & 0xfffe != 0xfffe
        }

        /// `utf8_encoded_valid_unichar(str, SIZE_MAX)` (`src/basic/utf8.c`
        /// line 529, with `utf8_encoded_to_unichar` of line 66): the
        /// length of the valid character at the start of `str`, a C string
        /// from there on.
        fn encoded_valid_unichar(str: &[u8]) -> Option<usize> {
            let at = |i: usize| str.get(i).copied().unwrap_or(0);
            let len = expected_len(at(0));
            if len <= 1 {
                return (len == 1).then_some(1);
            }
            if (0..len).any(|i| at(i) & 0x80 != 0x80) {
                return None;
            }
            let mut unichar = u32::from(at(0)) & [0x1f, 0x0f, 0x07, 0x03, 0x01][len - 2];
            for i in 1..len {
                if at(i) & 0xc0 != 0x80 {
                    return None;
                }
                unichar = unichar << 6 | u32::from(at(i) & 0x3f);
            }
            (encoded_len(unichar) == len && unichar_is_valid(unichar)).then_some(len)
        }

        /// `allow_listed_char_for_devnode` (`src/shared/device-nodes.c`
        /// line 14).
        fn allow_listed(c: u8, additional: &[u8]) -> bool {
            c.is_ascii_digit()
                || c.is_ascii_alphabetic()
                || b"#+-.:=@_".contains(&c)
                || additional.contains(&c)
        }

        /// `udev_replace_chars` (`src/shared/udev-util.c` line 342).
        pub(super) fn replace_chars(str: &[u8], allow: &[u8]) -> Vec<u8> {
            let mut str = string(str).to_vec();
            let mut i = 0;
            while i < str.len() {
                if allow_listed(str[i], allow) {
                    i += 1;
                    continue;
                }
                if str[i] == b'\\' && str.get(i + 1) == Some(&b'x') {
                    i += 2;
                    continue;
                }
                if let Some(len) = encoded_valid_unichar(&str[i..]).filter(|len| *len > 1) {
                    i += len;
                    continue;
                }
                str[i] = if isspace(str[i]) && allow.contains(&b' ') {
                    b' '
                } else {
                    b'_'
                };
                i += 1;
            }
            str
        }

        /// `sd_device_get_sysattr_value` (`src/libsystemd/sd-device/sd-device.c`
        /// line 2433): the line ends -- and NULs, which `strchr` finds --
        /// dropped off the file's end, read as a C string.
        pub(super) fn sysattr(file: &[u8]) -> Vec<u8> {
            let mut size = file.len();
            while size > 0 && b"\n\r\0".contains(&file[size - 1]) {
                size -= 1;
            }
            string(&file[..size]).to_vec()
        }

        /// `delete_trailing_chars(value, NULL)` (`src/basic/string-util.c`
        /// line 144).
        fn delete_trailing_whitespace(value: &[u8]) -> &[u8] {
            let end = value
                .iter()
                .rposition(|byte| !WHITESPACE.contains(byte))
                .map_or(0, |last| last + 1);
            &value[..end]
        }

        /// Whether `ATTRS{<attribute>}=="?*"` matches the value `value`,
        /// its trailing white space removed (`MATCH_REMOVE_TRAILING_WHITESPACE`).
        pub(super) fn matches(value: &[u8]) -> bool {
            !delete_trailing_whitespace(value).is_empty()
        }

        /// `$attr{<attribute>}` of the value `value` (`src/udev/udev-format.c`
        /// lines 289 and 290, `UDEV_ALLOWED_CHARS_INPUT` of
        /// `udev-format.h` line 9).
        pub(super) fn attribute(value: &[u8]) -> Vec<u8> {
            replace_chars(delete_trailing_whitespace(value), b"/ $%?,")
        }

        /// `SYMLINK+=` of a link of `literal` and `substituted` in turn,
        /// as `string_escape` stands at `escaped` (`src/udev/udev-rules.c`
        /// lines 2667 to 2678, `udev-format.c` line 427): each
        /// substitution's white space replaced, then the whole's characters
        /// -- the slash, and with no escape the space, allowed -- and the
        /// path below `/dev/disk/by-id` as `mangle_devname` simplifies it
        /// (`sd-device.c` line 618): none where it holds `..`.
        pub(super) fn symlink(parts: &[(&[u8], bool)], replace: bool) -> Option<String> {
            let mut format = Vec::new();
            for (part, substituted) in parts {
                if *substituted {
                    format.extend(replace_whitespace(part));
                } else {
                    format.extend_from_slice(part);
                }
            }
            let link = replace_chars(&format, if replace { b"/" } else { b"/ " });
            let path = String::from_utf8(link).ok()?;
            let mut kept = Vec::new();
            for component in path.split('/') {
                match component {
                    "" | "." => {}
                    ".." => return None,
                    _ => kept.push(component),
                }
            }
            Some(kept.join("/"))
        }
    }

    /// A bus a disk is on, with the sysfs and the links udev makes of its
    /// serial: the class of a property over them.
    #[derive(Debug, Clone, Copy)]
    enum Bus {
        /// virtio's own `serial`.
        Virtio,
        /// An `NVMe` controller's.
        Nvme,
        /// A SATA disk's page 0x80, by `ata_id`.
        Sata,
        /// A SCSI disk's page 0x80, and page 0x83's identifier of QEMU's
        /// kind, by `scsi_id`.
        Scsi,
        /// A USB stick's device, by `usb_id`.
        Usb,
        /// A USB stick's device, by `usb_id`, its SCSI device answering a
        /// page 0x80 of its own as a UAS bridge does, which no rule of
        /// udev's reads of a disk that comes out.
        Uas,
        /// An SD card's.
        Mmc,
    }

    /// The links in `/dev/disk/by-id` udev makes of the disk on `bus` whose
    /// serial is `raw` -- of QEMU's models, as udev's transcription
    /// ([`udev`]) runs 60-persistent-storage.rules -- and the one of them
    /// that names it by a serial, where one does.
    fn links_of(bus: Bus, raw: &[u8]) -> (Vec<String>, Option<String>) {
        match bus {
            Bus::Virtio => {
                let value = udev::sysattr(raw);
                if !udev::matches(&value) {
                    return (Vec::new(), None);
                }
                let serial = udev::attribute(&value);
                let link = by_id_name(udev::symlink(
                    &[literal(b"disk/by-id/virtio-"), substituted(&serial)],
                    false,
                ));
                let by_serial = link
                    .clone()
                    .filter(|name| !name.contains('/') && name.len() > "virtio-".len());
                (link.into_iter().collect(), by_serial)
            }
            Bus::Nvme => nvme_links(raw),
            Bus::Sata => {
                let serial =
                    udev::replace_chars(&udev::replace_whitespace(&raw[..raw.len().min(20)]), b"");
                let model = b"QEMU_HARDDISK";
                let id = if serial.is_empty() {
                    model.to_vec()
                } else {
                    [&model[..], b"_", &serial].concat()
                };
                let link = by_id_name(udev::symlink(
                    &[literal(b"disk/by-id/ata-"), substituted(&id)],
                    false,
                ));
                (
                    link.clone().into_iter().collect(),
                    link.filter(|_| !serial.is_empty()),
                )
            }
            Bus::Scsi => {
                // `scsi_id`'s `ID_SERIAL` of QEMU's `scsi-hd`, page 0x83's
                // vendor's own designator after the vendor and model, a C
                // string (`scsi_serial.c` lines 497 to 512, `scsi_id.c`
                // lines 437 to 439).
                let serial = [&b"0QEMU    QEMU HARDDISK   "[..], raw].concat();
                let serial = serial.split(|byte| *byte == 0).next().unwrap_or_default();
                let id = udev::replace_chars(&udev::replace_whitespace(serial), b"");
                let link = by_id_name(udev::symlink(
                    &[literal(b"disk/by-id/scsi-"), substituted(&id)],
                    false,
                ));
                let by_serial = link.clone().filter(|name| name.len() > "scsi-0".len());
                (link.into_iter().collect(), by_serial)
            }
            Bus::Usb | Bus::Uas => usb_links(raw),
            Bus::Mmc => {
                let value = udev::sysattr(raw);
                if !udev::matches(&value) {
                    return (Vec::new(), None);
                }
                let serial = udev::attribute(&value);
                let name = udev::attribute(b"SD32G");
                let link = by_id_name(udev::symlink(
                    &[
                        literal(b"disk/by-id/mmc-"),
                        substituted(&name),
                        literal(b"_"),
                        substituted(&serial),
                    ],
                    false,
                ));
                let by_serial = link
                    .clone()
                    .filter(|link| !link.contains('/') && link.len() > "mmc-SD32G_".len());
                (link.into_iter().collect(), by_serial)
            }
        }
    }

    /// A substitution of a link's format, its white space replaced.
    fn substituted(text: &[u8]) -> (&[u8], bool) {
        (text, true)
    }

    /// A literal part of a link's format.
    fn literal(text: &[u8]) -> (&[u8], bool) {
        (text, false)
    }

    /// A link's name below `/dev/disk/by-id`, of its path below `/dev`.
    fn by_id_name(link: Option<String>) -> Option<String> {
        link.and_then(|link| link.strip_prefix("disk/by-id/").map(str::to_owned))
    }

    /// [`links_of`] an `NVMe` disk: the obsolete link without escapes of
    /// namespace 1 (rules line 48), the one under `string_escape=replace`
    /// without its number (line 51) and the one with it (line 53), the
    /// last the one by a serial.
    fn nvme_links(raw: &[u8]) -> (Vec<String>, Option<String>) {
        let value = udev::sysattr(raw);
        if !udev::matches(&value) {
            return (Vec::new(), None);
        }
        let short = udev::attribute(&value);
        let model = udev::attribute(b"QEMU NVMe Ctrl");
        let mut links = Vec::new();
        if !short.contains(&b'/') {
            let serial = [&model[..], b"_", &short].concat();
            links.extend(by_id_name(udev::symlink(
                &[literal(b"disk/by-id/nvme-"), substituted(&serial)],
                false,
            )));
        }
        let serial = udev::replace_chars(&[&model[..], b"_", &short].concat(), b"");
        links.extend(by_id_name(udev::symlink(
            &[literal(b"disk/by-id/nvme-"), substituted(&serial)],
            true,
        )));
        let serial = udev::replace_chars(&[&model[..], b"_", &short, b"_1"].concat(), b"");
        let last = by_id_name(udev::symlink(
            &[literal(b"disk/by-id/nvme-"), substituted(&serial)],
            true,
        ));
        links.extend(last.clone());
        (links, last)
    }

    /// [`links_of`] a USB stick: `usb_id`'s, its serial dropped where a
    /// byte of it is refused.
    fn usb_links(raw: &[u8]) -> (Vec<String>, Option<String>) {
        let value = udev::sysattr(raw);
        let serial = if value
            .iter()
            .any(|byte| *byte < 0x20 || *byte > 0x7f || *byte == b',')
        {
            Vec::new()
        } else {
            udev::replace_chars(&udev::replace_whitespace(&value), b"")
        };
        let id = if serial.is_empty() {
            b"QEMU_QEMU_HARDDISK-0:0".to_vec()
        } else {
            [&b"QEMU_QEMU_HARDDISK_"[..], &serial, b"-0:0"].concat()
        };
        let link = by_id_name(udev::symlink(
            &[literal(b"disk/by-id/usb-"), substituted(&id)],
            false,
        ));
        (
            link.clone().into_iter().collect(),
            link.filter(|_| !serial.is_empty()),
        )
    }

    /// What stands before and after the serial in the link by serial of a
    /// disk on `bus` ([`links_of`]): QEMU's models, as the rules name them.
    fn serial_s_place(bus: Bus) -> (&'static str, &'static str) {
        match bus {
            Bus::Virtio => ("virtio-", ""),
            Bus::Nvme => ("nvme-QEMU_NVMe_Ctrl_", "_1"),
            Bus::Sata => ("ata-QEMU_HARDDISK_", ""),
            Bus::Scsi => ("scsi-0", ""),
            Bus::Usb | Bus::Uas => ("usb-QEMU_QEMU_HARDDISK_", "-0:0"),
            Bus::Mmc => ("mmc-SD32G_", ""),
        }
    }

    /// The disk on `bus` whose serial is `raw`, laid out under `at` as the
    /// kernel shows it -- its node in `dev`, its directory in `sys` -- and
    /// its links made in `by-id` as udev makes them ([`links_of`]): the
    /// node, the directory, and the link that names it by a serial.
    fn attached(
        at: &Path,
        bus: Bus,
        raw: &[u8],
    ) -> (std::path::PathBuf, std::path::PathBuf, Option<String>) {
        let put = |path: &str, contents: &[u8]| {
            let path = at.join(path);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
            std::fs::write(path, contents).expect("written");
        };
        let class = |device: &str, class: &str| {
            std::fs::create_dir_all(at.join("class").join(class)).expect("made");
            std::fs::create_dir_all(at.join(device)).expect("made");
            std::os::unix::fs::symlink(
                at.join("class").join(class),
                at.join(device).join("subsystem"),
            )
            .expect("a link");
        };
        let page = |raw: &[u8]| {
            let length = u16::try_from(raw.len()).expect("short");
            [&[0, 0x80][..], &length.to_be_bytes(), raw].concat()
        };
        let device = match bus {
            Bus::Virtio => {
                put("sys/sda/serial", raw);
                "devices/virtio1"
            }
            Bus::Nvme => {
                class("devices/nvme0", "nvme");
                put("devices/nvme0/serial", raw);
                "devices/nvme0"
            }
            Bus::Sata => {
                put("devices/0:0:0:0/vpd_pg80", &page(raw));
                put("devices/0:0:0:0/vendor", b"ATA     \n");
                "devices/0:0:0:0"
            }
            Bus::Scsi => {
                // QEMU's `scsi-hd`: its serial on page 0x80 and as page
                // 0x83's vendor's own designator, ASCII.
                put("devices/0:0:0:0/vpd_pg80", &page(raw));
                let length = u8::try_from(raw.len()).expect("short");
                put(
                    "devices/0:0:0:0/vpd_pg83",
                    &[&[0, 0x83, 0, length + 4, 0x02, 0x00, 0, length][..], raw].concat(),
                );
                put("devices/0:0:0:0/vendor", b"QEMU    \n");
                put("devices/0:0:0:0/model", b"QEMU HARDDISK   \n");
                "devices/0:0:0:0"
            }
            Bus::Usb | Bus::Uas => {
                put("devices/usb1/1-1/idVendor", b"46f4\n");
                put("devices/usb1/1-1/serial", raw);
                put("sys/sda/removable", b"1\n");
                let device = "devices/usb1/1-1/1-1:1.0/host0/target0:0:0/0:0:0:0";
                if matches!(bus, Bus::Uas) {
                    put(&format!("{device}/vpd_pg80"), b"\x00\x80\x00\x04UAS1");
                }
                device
            }
            Bus::Mmc => {
                class("devices/mmc0:0001", "mmc");
                put("devices/mmc0:0001/serial", raw);
                "devices/mmc0:0001"
            }
        };
        std::fs::create_dir_all(at.join(device)).expect("made");
        std::fs::create_dir_all(at.join("sys/sda")).expect("made");
        std::os::unix::fs::symlink(at.join(device), at.join("sys/sda/device")).expect("a link");
        put("dev/disk", b"");
        let node = at.join("dev/disk").canonicalize().expect("there");
        let (links, by_serial) = links_of(bus, raw);
        // udev's links of a device are a set: two rules that make one link
        // make it once.
        let links: std::collections::BTreeSet<String> = links.into_iter().collect();
        for link in links {
            let link = at.join("by-id").join(link);
            std::fs::create_dir_all(link.parent().expect("a parent")).expect("made");
            std::os::unix::fs::symlink(&node, link).expect("a link");
        }
        std::fs::create_dir_all(at.join("by-id")).expect("made");
        (node, at.join("sys/sda"), by_serial)
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: M19.67, REQ-STORAGE-348. Technique: property. Oracle: reference (systemd 257.13 transcribed).
        #[test]
        fn what_serial_found_matches_is_what_the_reader_writes_into_the_record(
            raw in atomos_testkit::disks::a_serial(),
            bus in proptest::sample::select(vec![
                Bus::Virtio, Bus::Nvme, Bus::Sata, Bus::Scsi, Bus::Usb, Bus::Uas, Bus::Mmc,
            ]),
        ) {
            // Whatever bytes a disk answers with, on every bus: the serial
            // the record writes of it (`of_the_disk`) is there exactly where
            // udev names the disk by a serial in a link of its own -- as its
            // C, transcribed step by step, makes that link -- and finds the
            // disk, alone, by that link (`found`).
            let directory = tempfile::tempdir().expect("a directory");
            let at = directory.path();
            let (node, sys, by_serial) = attached(at, bus, &raw);
            let written = atomos_hardware::serial::of_the_disk(&sys).expect("read");
            proptest::prop_assert_eq!(
                written.is_some(),
                by_serial.is_some(),
                "{:?} on {:?}: the record writes {:?}, udev names it {:?}",
                raw, bus, written, by_serial
            );
            if let (Some(written), Some(link)) = (written, by_serial) {
                // Exactly what udev wrote between the model's part of the
                // link and its end: no other end of it.
                let (before, after) = serial_s_place(bus);
                proptest::prop_assert_eq!(
                    link.strip_prefix(before).and_then(|rest| rest.strip_suffix(after)),
                    Some(written.as_str()),
                    "{:?} on {:?}", raw, bus
                );
                proptest::prop_assert!(names(&link, &written), "{} by {}", link, written);
                let sources = Sources {
                    by_id: &at.join("by-id"),
                    devices: &at.join("devices"),
                };
                proptest::prop_assert_eq!(found(&written, &sources).expect("found"), Some(node));
            }
        }
    }

    /// Verifies: M19.67, REQ-STORAGE-348. Technique: partition. Oracle: specification.
    #[test]
    fn a_disk_whose_serial_ends_as_a_partition_s_link_is_found_and_a_partition_is_not() {
        // Partition over what a link that ends in `-part<n>` leads to: a
        // whole disk -- a virtio disk whose serial ends so, linked
        // `virtio-<serial>` -- found by it; a partition, which the kernel's
        // directory of its numbers says is one -- passed over. Oracle: the
        // kernel's ABI (`partition`, Documentation/ABI/stable/sysfs-block).
        let directory = tempfile::tempdir().expect("a directory");
        let by_id = directory.path().join("by-id");
        let devices = directory.path().join("devices");
        std::fs::create_dir_all(&by_id).expect("made");
        let sources = Sources {
            by_id: &by_id,
            devices: &devices,
        };
        // A block device of this machine, as every test machine has one.
        let disk = atomos_testkit::disks::a_disk_of_this_machine()
            .expect("a block device of this machine, which every test machine has");
        std::os::unix::fs::symlink(&disk, by_id.join("virtio-S1-part1")).expect("a link");
        let real = disk.canonicalize().expect("there");
        assert_eq!(found("S1-part1", &sources).expect("found"), Some(real));
        let crate::admission::Identity::Device(numbers) =
            Found::at(&disk).expect("found").identity()
        else {
            panic!("{} is a block device", disk.display());
        };
        let under = devices.join(format!(
            "{}:{}",
            atomos_syscall::fs::major(numbers),
            atomos_syscall::fs::minor(numbers)
        ));
        std::fs::create_dir_all(&under).expect("made");
        std::fs::write(under.join("partition"), "1\n").expect("written");
        assert_eq!(found("S1-part1", &sources).expect("none"), None);
    }
}
