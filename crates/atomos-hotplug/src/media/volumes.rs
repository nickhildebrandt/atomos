// SPDX-License-Identifier: Apache-2.0

//! The volumes of a person's drives, as the kernel and udev know them: each
//! block device -- a whole disk or a partition -- of a drive that is a
//! person's medium, with what udev's rules found on it, read from its
//! record in udev's database.
//!
//! **A person's medium** is a drive the kernel says is removable (its
//! `removable`, set from the SCSI inquiry's RMB bit or the card reader's
//! slot), one that hangs off a USB device (a stick or a disk in a USB
//! case, which says `removable` 0 as often as not), or an SD card in a
//! slot of the machine's own (`mmcblk`, its card's `type` `SD`); never a
//! loop, RAM or mapped device, which are the system's (udisks's
//! `HintSystem` decides the same: `udiskslinuxdrive.c`'s removable and
//! USB tests).
//!
//! **A volume is known once udev has its record.** udev writes the record
//! before it announces the device on its own group, so a device whose
//! record is not there yet is one whose announcement is still to come:
//! it is passed over, and the round that announcement makes sees it.
//!
//! **Where a USB device hangs** is its [`Port`]: the root hub's bus and the
//! port of each hub on the way, as the kernel names the device (`1-4.4`).
//! Every USB device the machine holds is found with when udev first
//! handled it ([`Found::devices`]), hubs and readers with no medium among
//! them, so that a port can be remembered for what came to it while
//! nobody was present (attack-r27-1).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

use atomos_syscall::net::netlink::uevent::Record;

/// Where sysfs lists every block device, by its name.
const CLASS: &str = "class/block";

/// Where sysfs lists every USB device and interface, by its name.
const USB_DEVICES: &str = "bus/usb/devices";

/// The most hubs' ports a USB device's name goes through: USB's seven
/// tiers below the host, the root hub's port among them (USB 3.2, 10.1.1:
/// at most five hubs between the root hub and a device).
const MOST_PORTS: usize = 7;

/// Where a USB device hangs on the machine: its root hub's bus, and the
/// port of each hub on the way down to it, as the kernel names the device
/// in sysfs (`usb_set_device_state`'s `devpath`: `1-4.4` is the fourth
/// port of the hub on the fourth port of bus 1's root hub). The same port
/// is named the same whatever device comes to it, again and again, and
/// whatever medium a device holds: what attack-r27-1 remembers what came
/// while nobody was present by, never a block device's node, which the
/// kernel names anew for each device.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Port {
    /// The root hub's bus, from 1.
    bus: u16,
    /// The ports, from the root hub's down, each from 1.
    ports: Vec<u8>,
}

impl Port {
    /// The port the kernel's name of a USB device `name` says -- `1-4`,
    /// `1-4.4` --; none for any other name: a root hub (`usb1`), an
    /// interface (`1-4:1.0`), a number with a leading nought, one past
    /// its range or more ports than USB's tiers hold, so that each port has
    /// one name and the name read is the name written.
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        let (bus, ports) = name.split_once('-')?;
        let bus: u16 = number(bus)?;
        let ports: Vec<u8> = ports.split('.').map(number).collect::<Option<_>>()?;
        (bus > 0 && !ports.is_empty() && ports.len() <= MOST_PORTS && !ports.contains(&0))
            .then_some(Self { bus, ports })
    }

    /// Whether this port is `other` or lies below it, behind a hub on it:
    /// what came to `other` covers it.
    #[must_use]
    pub fn at_or_below(&self, other: &Self) -> bool {
        self.bus == other.bus && self.ports.starts_with(&other.ports)
    }
}

impl fmt::Display for Port {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{}-", self.bus)?;
        for (index, port) in self.ports.iter().enumerate() {
            if index > 0 {
                out.write_str(".")?;
            }
            write!(out, "{port}")?;
        }
        Ok(())
    }
}

/// The decimal number `text` is, of ASCII digits alone and no leading
/// nought; none for any other text.
fn number<T: std::str::FromStr>(text: &str) -> Option<T> {
    let digits = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    let canonical = text == "0" || !text.starts_with('0');
    if digits && canonical {
        text.parse().ok()
    } else {
        None
    }
}

/// A volume of a person's drive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Volume {
    /// Its name, as the kernel names it and `/dev` holds it: `sdb1`.
    pub name: String,
    /// The name of the drive's whole disk: `sdb` (its own for a disk read
    /// whole).
    pub disk: String,
    /// The device's number, `major:minor`.
    pub number: (u32, u32),
    /// The file system udev's rules found, by libblkid's name of its
    /// signature (`ID_FS_TYPE`); none where there is none.
    pub signature: Option<String>,
    /// Its label, as udev made it safe to show (`ID_FS_LABEL`).
    pub label: Option<String>,
    /// Its UUID (`ID_FS_UUID`).
    pub uuid: Option<String>,
    /// When udev first handled it, in microseconds of `CLOCK_MONOTONIC`
    /// (its record's `I:`): when it came.
    pub first_handled: Option<u64>,
    /// The port of the USB device its drive hangs off; none where it hangs
    /// off none.
    pub port: Option<Port>,
    /// Its drive's serial, as udev names it (`ID_SERIAL`): the medium's
    /// name in the media service's journal of acts, which outlasts the
    /// kernel's name of its disk.
    pub serial: Option<String>,
}

/// A drive of a person's: its whole disk, and where it can be taken off
/// the machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drive {
    /// The whole disk's name.
    pub disk: String,
    /// The SCSI device's directory in sysfs, whose `delete` lets the disk
    /// go after its cache is written; none where it is no SCSI disk.
    pub scsi: Option<PathBuf>,
    /// The USB device's directory in sysfs, whose `remove` turns its port
    /// off; none where it hangs off no USB device.
    pub usb: Option<PathBuf>,
}

/// What the machine holds now: every volume of a person's drive udev has
/// a record of, by its name, each such drive, by its disk's name, and
/// every USB device, by its port.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Found {
    /// The volumes, by name.
    pub volumes: BTreeMap<String, Volume>,
    /// The drives, by their disk's name.
    pub drives: BTreeMap<String, Drive>,
    /// Every USB device but the root hubs, by its port, with when udev
    /// first handled it -- in microseconds of `CLOCK_MONOTONIC`, none where
    /// its record says no time or there is no record yet.
    pub devices: BTreeMap<Port, Option<u64>>,
    /// The disks something of the kernel's holds beneath any mount: a
    /// volume or the disk itself with a holder in sysfs (`holders/` -- a
    /// device mapper's or an md array's member, a disk open for an
    /// encrypted, verified or logical volume), or a volume whose signature
    /// says the kernel uses it without a mount of its own
    /// ([`HELD_SIGNATURES`]).
    pub held: BTreeSet<String>,
}

/// The signatures of a volume the kernel uses with no mount of its own and
/// no holder in sysfs: a ZFS pool's member, whose datasets the mount table
/// names by no device of the disk's, and swap. A disk holding one is the
/// system's, never a person's medium to unmount or let go.
pub const HELD_SIGNATURES: [&str; 2] = ["swap", "zfs_member"];

impl Found {
    /// The disks the system itself uses, which are no person's media
    /// whatever their bus: those with a volume `mounts`, the kernel's mount
    /// table, holds mounted anywhere but below `media` (`/run/media`) -- an
    /// update slot, an ESP --, and those [`Found::held`] names -- a pool's
    /// member on a USB disk, an encrypted or logical volume's disk, swap.
    #[must_use]
    pub fn in_the_system_s_use(
        &self,
        mounts: &[atomos_mounts::Mount],
        media: &Path,
    ) -> BTreeSet<String> {
        self.volumes
            .values()
            .filter(|volume| {
                let number = format!("{}:{}", volume.number.0, volume.number.1);
                mounts
                    .iter()
                    .any(|mount| mount.device == number && !mount.point.starts_with(media))
            })
            .map(|volume| volume.disk.clone())
            .chain(self.held.iter().cloned())
            .collect()
    }

    /// The drive whose disk is `disk`, as it may be let go alone: its USB
    /// device's port left on where another disk hangs off the same device
    /// -- a card reader's other slots --, and an optical drive kept, its
    /// tray opened by its button once nothing is mounted of it.
    #[must_use]
    pub fn alone(&self, disk: &str) -> Option<Drive> {
        let drive = self.drives.get(disk)?;
        if disk.starts_with("sr") {
            return Some(Drive {
                disk: drive.disk.clone(),
                scsi: None,
                usb: None,
            });
        }
        let shared = self
            .drives
            .values()
            .any(|other| other.disk != drive.disk && other.usb.is_some() && other.usb == drive.usb);
        Some(Drive {
            usb: if shared { None } else { drive.usb.clone() },
            ..drive.clone()
        })
    }
}

/// Every volume of a person's drive below `sys` (`/sys`) that udev has a
/// record of below `records` (`/run/udev/data`), and every USB device. A
/// device that cannot be read -- gone while it was read, or a record udev
/// never writes -- is passed over: the announcement of its change makes
/// another round.
#[must_use]
pub fn found(sys: &Path, records: &Path) -> Found {
    let mut found = Found {
        devices: devices(sys, records),
        ..Found::default()
    };
    let Ok(entries) = std::fs::read_dir(sys.join(CLASS)) else {
        return found;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Ok(place) = std::fs::canonicalize(entry.path()) else {
            continue;
        };
        let partition = place.join("partition").exists();
        // A partition's disk is its parent in sysfs; a path that has none
        // is `/`, which no entry of the class resolves to.
        let disk_place = if partition {
            place.parent().unwrap_or(&place).to_path_buf()
        } else {
            place.clone()
        };
        let Some(drive) = drive_of(&disk_place) else {
            continue;
        };
        let Some(number) = number_of(&place) else {
            continue;
        };
        let Ok(bytes) = std::fs::read(records.join(format!("b{}:{}", number.0, number.1))) else {
            continue;
        };
        let Ok(record) = Record::read(&bytes) else {
            continue;
        };
        let text = |key: &str| {
            record
                .property(key)
                .map(|value| String::from_utf8_lossy(value).into_owned())
                .filter(|value| !value.is_empty())
        };
        // A whole disk that holds a partition table is no volume, whatever
        // signature it shows besides: an installer's hybrid image shows its
        // ISO 9660 on the disk and on its first partition, and udisks hides
        // the disk.
        let tabled = !partition && text("ID_PART_TABLE_TYPE").is_some();
        let signature = text("ID_FS_TYPE");
        if held_by_the_kernel(&place)
            || held_by_the_kernel(&disk_place)
            || signature
                .as_deref()
                .is_some_and(|signature| HELD_SIGNATURES.contains(&signature))
        {
            found.held.insert(drive.disk.clone());
        }
        found.volumes.insert(
            name.clone(),
            Volume {
                name,
                disk: drive.disk.clone(),
                number,
                signature: if tabled { None } else { signature },
                label: text("ID_FS_LABEL"),
                uuid: text("ID_FS_UUID"),
                first_handled: record.first_handled(),
                port: drive
                    .usb
                    .as_deref()
                    .and_then(Path::file_name)
                    .and_then(|name| Port::named(&name.to_string_lossy()))
                    .map(|port| paired(sys, port)),
                serial: text("ID_SERIAL"),
            },
        );
        found.drives.insert(drive.disk.clone(), drive);
    }
    found
}

/// Whether the block device at `place` in sysfs is held by another of the
/// kernel's (its `holders/` names one); one whose holders are there and
/// cannot be read counts as held, so that a disk is never taken for a
/// person's by a read that failed. A device with no `holders/` at all is
/// held by nothing.
fn held_by_the_kernel(place: &Path) -> bool {
    match std::fs::read_dir(place.join("holders")) {
        Ok(mut holders) => holders.next().is_some(),
        Err(error) => error.kind() != std::io::ErrorKind::NotFound,
    }
}

/// The port `port` is to the marks: itself, or, where the kernel pairs it
/// with a port of another bus -- a USB 3 port's USB 2 half, a USB 2 port's
/// USB 3 half, on a root hub or a hub alike (`usb<bus>-port<n>/peer`,
/// `<hub>-port<n>/peer` in sysfs) --, the one of the two on the lower bus:
/// so that a device that leaves and comes back at another speed comes back
/// to the same port (the self-review's finding 2).
fn paired(sys: &Path, port: Port) -> Port {
    match peer_of(sys, &port) {
        Some(peer) if peer < port => peer,
        _ => port,
    }
}

/// The port the kernel pairs `port` with, read from its hub's port's
/// `peer` link below `sys`; none where it pairs it with none.
fn peer_of(sys: &Path, port: &Port) -> Option<Port> {
    let (last, above) = port.ports.split_last()?;
    let (hub, interface) = if above.is_empty() {
        (format!("usb{}", port.bus), format!("{}-0:1.0", port.bus))
    } else {
        let hub = Port {
            bus: port.bus,
            ports: above.to_vec(),
        }
        .to_string();
        let interface = format!("{hub}:1.0");
        (hub, interface)
    };
    let link = sys
        .join(USB_DEVICES)
        .join(&hub)
        .join(interface)
        .join(format!("{hub}-port{last}"))
        .join("peer");
    let target = std::fs::read_link(link).ok()?;
    let name = target.file_name()?.to_str()?;
    let (hub, at) = name.rsplit_once("-port")?;
    let at: u8 = number(at)?;
    let mut peer = match hub.strip_prefix("usb") {
        Some(bus) => Port {
            bus: number(bus)?,
            ports: Vec::new(),
        },
        None => Port::named(hub)?,
    };
    peer.ports.push(at);
    (peer.bus > 0 && at > 0 && peer.ports.len() <= MOST_PORTS).then_some(peer)
}

/// Every USB device below `sys` but the root hubs, by its port, with when
/// udev first handled it, from its record below `records`
/// (`c<major>:<minor>`).
fn devices(sys: &Path, records: &Path) -> BTreeMap<Port, Option<u64>> {
    let Ok(entries) = std::fs::read_dir(sys.join(USB_DEVICES)) else {
        return BTreeMap::new();
    };
    entries
        .flatten()
        .filter_map(|entry| {
            let port = paired(sys, Port::named(&entry.file_name().to_string_lossy())?);
            let first_handled = number_of(&entry.path())
                .and_then(|(major, minor)| {
                    std::fs::read(records.join(format!("c{major}:{minor}"))).ok()
                })
                .and_then(|bytes| Record::read(&bytes).ok()?.first_handled());
            Some((port, first_handled))
        })
        .collect()
}

/// The drive whose whole disk is at `disk` in sysfs, where it is a
/// person's medium.
fn drive_of(disk: &Path) -> Option<Drive> {
    let name = disk.file_name()?.to_string_lossy().into_owned();
    if ["loop", "ram", "zram", "dm-", "md", "nbd"]
        .iter()
        .any(|system| name.starts_with(system))
    {
        return None;
    }
    let device = std::fs::canonicalize(disk.join("device")).ok();
    let usb = device.as_deref().and_then(usb_device);
    let removable = read_trimmed(&disk.join("removable")).as_deref() == Some("1");
    let card = name.starts_with("mmcblk")
        && read_trimmed(&disk.join("device/type")).as_deref() == Some("SD");
    if !(removable || usb.is_some() || card) {
        return None;
    }
    let scsi = device.filter(|device| device.join("delete").exists());
    Some(Drive {
        disk: name,
        scsi,
        usb,
    })
}

/// The USB device `device` hangs off, where it hangs off one: the nearest
/// directory above it that holds a USB device's `idVendor`.
fn usb_device(device: &Path) -> Option<PathBuf> {
    device
        .ancestors()
        .find(|place| place.join("idVendor").exists() && place.join("remove").exists())
        .map(Path::to_path_buf)
}

/// The number of the block device at `place`, from its `dev`:
/// `major:minor`.
fn number_of(place: &Path) -> Option<(u32, u32)> {
    let text = read_trimmed(&place.join("dev"))?;
    let (major, minor) = text.split_once(':')?;
    Some((major.parse().ok()?, minor.parse().ok()?))
}

/// The file at `path`, its line's end taken off; none where it cannot be
/// read.
fn read_trimmed(path: &Path) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|text| text.trim_end().to_owned())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::Path;

    use proptest::prelude::*;

    use super::{Drive, Found, Port, found};

    /// A block device laid in a test's sysfs below `sys`: its directory
    /// below `devices`, and its link in the class.
    pub(crate) fn laid(
        sys: &Path,
        devices: &str,
        name: &str,
        number: &str,
        files: &[(&str, &str)],
    ) {
        let place = sys.join(devices);
        std::fs::create_dir_all(&place).expect("a device");
        std::fs::write(place.join("dev"), format!("{number}\n")).expect("its number");
        for (file, text) in files {
            let path = place.join(file);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("a directory");
            std::fs::write(path, text).expect("a file");
        }
        let class = sys.join("class/block");
        std::fs::create_dir_all(&class).expect("the class");
        std::os::unix::fs::symlink(&place, class.join(name)).expect("its link");
    }

    /// udev's record of a device, as it writes it.
    pub(crate) fn recorded(records: &Path, number: &str, lines: &str) {
        std::fs::create_dir_all(records).expect("the database");
        std::fs::write(records.join(format!("b{number}")), lines).expect("a record");
    }

    /// The USB device at `usb` below `sys`, port 2-1 of the second bus,
    /// with udev's record of it below `records` (first handled at 77), and
    /// the bus's list of its devices: the stick, its root hub and its
    /// interface, of which the stick alone hangs on a port.
    fn a_usb_stick_on_its_port(sys: &Path, records: &Path, usb: &str) {
        std::fs::create_dir_all(sys.join(usb)).expect("the USB device");
        std::fs::write(sys.join(usb).join("idVendor"), "0781\n").expect("its vendor");
        std::fs::write(sys.join(usb).join("remove"), "").expect("its switch");
        std::fs::write(sys.join(usb).join("dev"), "189:129\n").expect("its number");
        let listed = sys.join("bus/usb/devices");
        std::fs::create_dir_all(&listed).expect("the bus's list");
        for (name, place) in [
            ("2-1", usb.to_owned()),
            ("usb2", "devices/pci0000:00/0000:00:14.0/usb2".to_owned()),
            ("2-1:1.0", format!("{usb}/2-1:1.0")),
        ] {
            std::fs::create_dir_all(sys.join(&place)).expect("a device");
            std::os::unix::fs::symlink(sys.join(&place), listed.join(name)).expect("its link");
        }
        std::fs::create_dir_all(records).expect("the database");
        std::fs::write(records.join("c189:129"), "I:77\nE:ID_VENDOR_ID=0781\n").expect("a record");
    }

    /// What [`a_usb_stick_on_its_port`] laid, as `found` says it: the
    /// stick's partition on port 2-1 with its drive's serial, the removable
    /// disk on none, and the bus's devices but its root hub by their ports.
    fn on_its_port(found: &Found) {
        assert_eq!(
            found.volumes["sdb1"].port,
            Port::named("2-1"),
            "the stick's port"
        );
        assert_eq!(
            found.volumes["sdb1"].serial.as_deref(),
            Some("SanDisk_Cruzer_4C53")
        );
        assert_eq!(found.volumes["sdc"].port, None, "on no USB device");
        assert_eq!(
            found.devices.iter().collect::<Vec<_>>(),
            [(&Port::named("2-1").expect("a port"), &Some(77))],
            "the USB devices but the root hub, each by its port"
        );
    }

    /// The machine's block devices of `only_a_person_s_media_with_udev_s_record_are_volumes`
    /// laid in `sys`, with their records in `records`: a USB stick's
    /// partition and its disk, a removable disk read whole, an SD card in
    /// the machine's slot, the machine's own disk, a loop device, and a
    /// stick whose record udev has not written yet. The stick's USB device
    /// and its SCSI device, below `sys`.
    fn the_machine_s_disks_laid(sys: &Path, records: &Path) -> (&'static str, String) {
        let usb = "devices/pci0000:00/0000:00:14.0/usb2/2-1";
        let stick = format!("{usb}/2-1:1.0/host6/target6:0:0/6:0:0:0");
        a_usb_stick_on_its_port(sys, records, usb);
        std::fs::create_dir_all(sys.join(&stick)).expect("the SCSI device");
        std::fs::write(sys.join(&stick).join("delete"), "").expect("its switch");
        laid(
            sys,
            &format!("{stick}/block/sdb"),
            "sdb",
            "8:16",
            &[("removable", "0\n")],
        );
        std::os::unix::fs::symlink(sys.join(&stick), sys.join(&stick).join("block/sdb/device"))
            .expect("its device");
        laid(
            sys,
            &format!("{stick}/block/sdb/sdb1"),
            "sdb1",
            "8:17",
            &[("partition", "1\n")],
        );
        // An installer's hybrid image: ISO 9660 on the disk beside its
        // partition table.
        recorded(
            records,
            "8:16",
            "E:ID_PART_TABLE_TYPE=dos\nE:ID_FS_TYPE=iso9660\n",
        );
        recorded(
            records,
            "8:17",
            "S:disk/by-label/FOTOS\nI:1234\nE:ID_FS_TYPE=vfat\nE:ID_FS_LABEL=FOTOS\nE:ID_FS_UUID=1A2B-3C4D\nE:ID_SERIAL=SanDisk_Cruzer_4C53\nG:systemd\nV:1\n",
        );
        // A removable disk read whole, an SD card in the machine's slot, the
        // machine's own disk and a loop device, each with its record.
        for (place, name, number, attributes, record) in [
            (
                "devices/virtual/sdc",
                "sdc",
                "8:32",
                &[("removable", "1\n")][..],
                "exfat",
            ),
            (
                "devices/platform/mmc0/mmcblk0",
                "mmcblk0",
                "179:0",
                &[("removable", "0\n"), ("device/type", "SD\n")][..],
                "exfat",
            ),
            (
                "devices/pci/nvme0n1",
                "nvme0n1",
                "259:0",
                &[("removable", "0\n")][..],
                "zfs_member",
            ),
            (
                "devices/virtual/loop0",
                "loop0",
                "7:0",
                &[("removable", "1\n")][..],
                "squashfs",
            ),
        ] {
            laid(sys, place, name, number, attributes);
            recorded(records, number, &format!("E:ID_FS_TYPE={record}\n"));
        }
        laid(
            sys,
            "devices/virtual/sdd",
            "sdd",
            "8:48",
            &[("removable", "1\n")],
        );
        (usb, stick)
    }

    /// Verifies: REQ-PERIPHERAL-136. Technique: partition. Oracle: specification.
    /// The machine's block devices partitioned by what they are: a USB
    /// stick's partition and its disk, a removable disk read whole, an SD
    /// card in the machine's slot, the machine's own disk, a loop device,
    /// and a stick whose record udev has not written yet. Only a person's
    /// media are volumes, each with what its record says, and a volume
    /// without a record is not yet one (udisks's `HintSystem`, the kernel's
    /// `removable`).
    #[test]
    fn only_a_person_s_media_with_udev_s_record_are_volumes() {
        let root = tempfile::tempdir().expect("a directory");
        let sys = root.path().join("sys");
        let records = root.path().join("udev");
        let (usb, stick) = the_machine_s_disks_laid(&sys, &records);

        let found = found(&sys, &records);
        let names: Vec<&str> = found.volumes.keys().map(String::as_str).collect();
        assert_eq!(names, ["mmcblk0", "sdb", "sdb1", "sdc"]);
        let fotos = &found.volumes["sdb1"];
        assert_eq!(fotos.disk, "sdb");
        assert_eq!(fotos.number, (8, 17));
        assert_eq!(fotos.signature.as_deref(), Some("vfat"));
        assert_eq!(fotos.label.as_deref(), Some("FOTOS"));
        assert_eq!(fotos.uuid.as_deref(), Some("1A2B-3C4D"));
        assert_eq!(
            fotos.first_handled,
            Some(1234),
            "when udev first handled it"
        );
        on_its_port(&found);
        assert_eq!(found.volumes["sdb"].signature, None, "a partition table");
        let canonical = |path: &str| std::fs::canonicalize(sys.join(path)).expect("a place");
        assert_eq!(
            found.drives["sdb"],
            Drive {
                disk: "sdb".to_owned(),
                scsi: Some(canonical(&stick)),
                usb: Some(canonical(usb)),
            }
        );
        assert_eq!(found.drives["sdc"].usb, None);
        assert_eq!(found.drives["mmcblk0"].scsi, None);
    }

    /// Verifies: REQ-PERIPHERAL-136. Technique: fault-injection. Oracle: specification.
    /// A sysfs without the class, a device whose number cannot be read and
    /// a record udev never writes: nothing found of them, and nothing
    /// fails.
    #[test]
    fn what_cannot_be_read_is_passed_over() {
        let root = tempfile::tempdir().expect("a directory");
        let sys = root.path().join("sys");
        let records = root.path().join("udev");
        assert_eq!(found(&sys, &records), super::Found::default());
        laid(
            &sys,
            "devices/virtual/sdc",
            "sdc",
            "eight",
            &[("removable", "1\n")],
        );
        laid(
            &sys,
            "devices/virtual/sdd",
            "sdd",
            "8:48",
            &[("removable", "1\n")],
        );
        recorded(&records, "8:48", "E:ID_FS_TYPE=vfat");
        std::os::unix::fs::symlink(root.path().join("nowhere"), sys.join("class/block/sde"))
            .expect("a dangling link");
        assert_eq!(found(&sys, &records), super::Found::default());
    }

    /// Verifies: REQ-PERIPHERAL-138. Technique: decision-table. Oracle: specification.
    /// What may be let go alone, and what the system uses: a card reader's
    /// two slots hang off one USB device, so ejecting one leaves the
    /// device's port on; a stick of its own has its port turned off; an
    /// optical drive is neither deleted nor turned off -- its tray opens
    /// by its button once it is unmounted --; a drive unknown is none. A
    /// disk with a volume mounted outside the people's place is the
    /// system's, one mounted below it is not.
    #[test]
    fn a_drive_is_let_go_alone_and_the_system_s_disks_are_known() {
        let drive = |disk: &str, usb: Option<&str>| Drive {
            disk: disk.to_owned(),
            scsi: Some(Path::new("/sys/scsi").join(disk)),
            usb: usb.map(|usb| Path::new("/sys/usb").join(usb)),
        };
        let mut found = super::Found::default();
        for each in [
            drive("sdb", Some("2-1")),
            drive("sdc", Some("2-1")),
            drive("sdd", Some("2-2")),
            drive("sr0", None),
        ] {
            found.drives.insert(each.disk.clone(), each);
        }
        assert_eq!(
            found.alone("sdb"),
            Some(Drive {
                usb: None,
                ..drive("sdb", None)
            })
        );
        assert_eq!(found.alone("sdd"), Some(drive("sdd", Some("2-2"))));
        assert_eq!(
            found.alone("sr0"),
            Some(Drive {
                disk: "sr0".to_owned(),
                scsi: None,
                usb: None
            })
        );
        assert_eq!(found.alone("sdz"), None);

        for (name, number) in [("sdb1", (8, 17)), ("sdd1", (8, 49))] {
            found.volumes.insert(
                name.to_owned(),
                super::Volume {
                    name: name.to_owned(),
                    disk: name.trim_end_matches('1').to_owned(),
                    number,
                    signature: Some("vfat".to_owned()),
                    label: None,
                    uuid: None,
                    first_handled: None,
                    port: None,
                    serial: None,
                },
            );
        }
        let mount = |device: &str, point: &str| atomos_mounts::Mount {
            id: 1,
            device: device.to_owned(),
            root: "/".into(),
            point: point.into(),
            options: Vec::new(),
            kind: "vfat".to_owned(),
            source: device.into(),
            file_system_options: Vec::new(),
        };
        let mounts = [
            mount("8:17", "/efi"),
            mount("8:49", "/run/media/anna/STICK"),
        ];
        assert_eq!(
            found.in_the_system_s_use(&mounts, Path::new("/run/media")),
            ["sdb".to_owned()].into_iter().collect()
        );
    }

    /// Verifies: REQ-PERIPHERAL-137. Technique: partition. Oracle: specification.
    /// A port's two halves are one port to the marks: a root hub's port of
    /// the USB 3 bus paired with the USB 2 bus's (`usb2-port1/peer`), and a
    /// hub's port behind it (`2-1-port3/peer`), are named by the lower bus's
    /// half; a port paired with none, or whose link names no port, is
    /// itself (the self-review's finding 2: a device that came back at
    /// another speed).
    #[test]
    fn a_port_s_usb_2_and_usb_3_halves_are_one_port() {
        let root = tempfile::tempdir().expect("a directory");
        let sys = root.path().join("sys");
        let devices = sys.join("bus/usb/devices");
        for (port_dir, target) in [
            (
                "usb2/2-0:1.0/usb2-port1",
                "../../../usb1/1-0:1.0/usb1-port1",
            ),
            (
                "usb1/1-0:1.0/usb1-port1",
                "../../../usb2/2-0:1.0/usb2-port1",
            ),
            ("2-1/2-1:1.0/2-1-port3", "../../../1-1/1-1:1.0/1-1-port3"),
            (
                "usb2/2-0:1.0/usb2-port2",
                "../../../usb1/1-0:1.0/not-a-port",
            ),
        ] {
            let place = devices.join(port_dir);
            std::fs::create_dir_all(&place).expect("a port");
            std::os::unix::fs::symlink(target, place.join("peer")).expect("its peer");
        }
        let paired =
            |name: &str| super::paired(&sys, Port::named(name).expect("a port")).to_string();
        assert_eq!(paired("2-1"), "1-1", "the USB 3 half");
        assert_eq!(paired("1-1"), "1-1", "the USB 2 half");
        assert_eq!(paired("2-1.3"), "1-1.3", "behind a hub");
        assert_eq!(paired("2-2"), "2-2", "a link that names no port");
        assert_eq!(paired("3-1"), "3-1", "paired with none");
    }

    /// Verifies: REQ-PERIPHERAL-138. Technique: partition. Oracle: specification.
    /// The disks the kernel holds beneath any mount, partitioned: a ZFS
    /// pool's member, whose datasets the mount table names by no device of
    /// the disk's; a partition a device mapper holds (`holders/dm-0`); a
    /// disk held whole; swap; and, the breaker, a stick of a person's held
    /// by nothing. Each held one is the system's though nothing of it is
    /// mounted (the self-review's finding 1: an external pool's member let
    /// go by a person's Eject).
    #[test]
    fn a_disk_the_kernel_holds_without_a_mount_is_the_system_s() {
        let root = tempfile::tempdir().expect("a directory");
        let sys = root.path().join("sys");
        let records = root.path().join("udev");
        for (place, name, number, files, signature) in [
            (
                "devices/virtual/sde",
                "sde",
                "8:64",
                &[("removable", "1\n")][..],
                "zfs_member",
            ),
            (
                "devices/virtual/sdf",
                "sdf",
                "8:80",
                &[("removable", "1\n")][..],
                "",
            ),
            (
                "devices/virtual/sdf/sdf1",
                "sdf1",
                "8:81",
                &[("partition", "1\n"), ("holders/dm-0", "")][..],
                "crypto_LUKS",
            ),
            (
                "devices/virtual/sdg",
                "sdg",
                "8:96",
                &[("removable", "1\n"), ("holders/md0", "")][..],
                "linux_raid_member",
            ),
            (
                "devices/virtual/sdh",
                "sdh",
                "8:112",
                &[("removable", "1\n")][..],
                "swap",
            ),
            (
                "devices/virtual/sdi",
                "sdi",
                "8:128",
                &[("removable", "1\n")][..],
                "vfat",
            ),
        ] {
            laid(&sys, place, name, number, files);
            recorded(&records, number, &format!("E:ID_FS_TYPE={signature}\n"));
        }

        let found = found(&sys, &records);
        let held: Vec<&str> = found.held.iter().map(String::as_str).collect();
        assert_eq!(held, ["sde", "sdf", "sdg", "sdh"]);
        let used: Vec<String> = found
            .in_the_system_s_use(&[], Path::new("/run/media"))
            .into_iter()
            .collect();
        assert_eq!(used, ["sde", "sdf", "sdg", "sdh"], "nothing mounted");
        assert!(found.volumes.contains_key("sdi"), "a person's stick");
    }

    /// Verifies: REQ-PERIPHERAL-137. Technique: partition. Oracle: specification.
    /// The kernel's names of USB devices partitioned: a device on a root
    /// hub's port and one behind hubs are ports; a root hub, an interface,
    /// a bus or port of nought, a leading nought, a number past its range,
    /// more ports than USB's seven tiers, an empty part and any other
    /// character are none -- one name for each port (attack-r27-1).
    #[test]
    fn a_usb_device_s_name_is_its_port_and_nothing_else_is() {
        for name in ["1-4", "1-4.4", "12-1.2.3.4.5.6.7", "65535-255"] {
            let port = Port::named(name).unwrap_or_else(|| panic!("{name}"));
            assert_eq!(port.to_string(), name);
        }
        for name in [
            "usb1",
            "1-4:1.0",
            "0-1",
            "1-0",
            "1-04",
            "01-4",
            "65536-1",
            "1-256",
            "1-1.2.3.4.5.6.7.8",
            "1-",
            "-4",
            "1-4.",
            "1-4..1",
            "1-+4",
            "1-4 ",
            "",
        ] {
            assert_eq!(Port::named(name), None, "{name:?}");
        }
        let hub = Port::named("1-4").expect("a port");
        let behind = Port::named("1-4.2").expect("a port");
        assert!(behind.at_or_below(&hub) && hub.at_or_below(&hub));
        assert!(!hub.at_or_below(&behind));
        for other in ["1-40", "2-4.2", "1-3.4"] {
            assert!(
                !Port::named(other).expect("a port").at_or_below(&hub),
                "{other}"
            );
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-PERIPHERAL-137. Technique: property. Oracle: round-trip.
        /// Any port's name reads back as the same port, and a port is at or
        /// below another exactly where the other's ports begin its own on
        /// the same bus.
        #[test]
        fn a_port_s_name_reads_back_and_below_is_a_prefix(
            bus in 1_u16..=8,
            ports in proptest::collection::vec(1_u8..=4, 1..=7),
            other in proptest::collection::vec(1_u8..=4, 1..=7),
        ) {
            let name = format!(
                "{bus}-{}",
                ports.iter().map(ToString::to_string).collect::<Vec<_>>().join(".")
            );
            let port = Port::named(&name).expect("a port");
            prop_assert_eq!(port.to_string(), name);
            let other_name = format!(
                "{bus}-{}",
                other.iter().map(ToString::to_string).collect::<Vec<_>>().join(".")
            );
            let above = Port::named(&other_name).expect("a port");
            prop_assert_eq!(port.at_or_below(&above), ports.starts_with(&other));
        }
    }
}
