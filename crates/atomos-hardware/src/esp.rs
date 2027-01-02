// SPDX-License-Identifier: Apache-2.0

//! The ESP the boot loader started the running machine from, told as the
//! running machine shows it (decision 0067, amended 2026-12-31;
//! REQ-BOOT-269): of the partitions udev knows by the GUID systemd-stub
//! names in `LoaderDevicePartUUID`, the one on a disk the running root is
//! read from -- the disk of the slot verified at this start -- and every
//! other one beside it, on another disk: a copy of the disk, or one made to
//! pass for it, the GUID being no secret. One judgement, which the test
//! daemon's claim of the machine's ID (`boot:machine_id_kept`) and the
//! hardware harness's rollback trial both hold a machine to; PID 1 makes
//! the same choice before udev runs, from the disks' own tables
//! (`atomos_init::esp::carried`).
//!
//! udev's link `/dev/disk/by-partuuid/<GUID>` is no answer: where two
//! partitions carry the GUID it names whichever udev saw last, a stick's as
//! readily as the machine's own (attack-r42, phase D). A carrier is told
//! by its device's numbers, as udev's record of it is named, and its disk
//! by where the kernel keeps that device.
//!
//! Read under a root it is handed, as the rest of the crate reads: `/` on
//! the machine, a tree laid out in a test.

use std::path::Path;

use atomos_uefi_identifiers::Variable;
use atomos_uefi_variables::Variables;

/// The name the device-mapper gives the verity device the running root is
/// read through, as systemd names it and `atomos-init` makes it.
const ROOT: &str = "root";

/// The line of udev's record of a block device that says its partition's
/// unique GUID, as libblkid writes it, before the GUID.
const PART_ENTRY_UUID: &str = "E:ID_PART_ENTRY_UUID=";

/// The ESP the boot loader started the machine from, and the partitions on
/// other disks that carry its GUID too.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Started {
    /// The GUID `LoaderDevicePartUUID` names, in small letters.
    pub uuid: String,
    /// The partition, as the kernel names it: `sda1`.
    pub partition: String,
    /// Its disk, a disk the running root is read from: `sda`.
    pub disk: String,
    /// Its device's numbers, `major:minor`, as the kernel writes them.
    pub device: String,
    /// Every other partition udev knows by the GUID, on another disk: by
    /// its name where the kernel shows it, by udev's record's (`b8:17`)
    /// where it does not.
    pub others: Vec<String>,
}

atomos_error::error! {
    /// Why the ESP the boot loader started from is not known.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unknown {
        /// No `LoaderDevicePartUUID`: the boot loader did not say it.
        #[error("the boot loader did not say the partition it started from")]
        Unsaid,
        /// No partition udev knows carries the GUID.
        #[error(
            "the partition the boot loader started from, {0}, is not among the machine's partitions"
        )]
        Partition(String),
        /// The partitions carrying the GUID are on disks the running root is
        /// not read from.
        #[error(
            "the boot loader's ESP is on {esp}, the running root on {root}: none carrying its GUID \
             is on the disk the machine runs from"
        )]
        Disk {
            /// The disks of the partitions carrying the GUID.
            esp: String,
            /// The root's disks, or that none was found.
            root: String,
        },
        /// More than one partition carrying the GUID is on the root's disks.
        #[error(
            "udev knows {count} partitions by the boot loader's PARTUUID {uuid}, and more than one \
             on the disks the running root is read from, {partitions}: which of them the machine \
             started from is not known"
        )]
        Ambiguous {
            /// The GUID.
            uuid: String,
            /// How many partitions udev knows by it.
            count: usize,
            /// The ones on the root's disks, by name.
            partitions: String,
        },
    }
}

/// The ESP the boot loader started the machine whose files are under
/// `root` from: of the partitions udev knows by the GUID the boot loader
/// names, the one on a disk the running root -- the device-mapper's
/// `root` -- is read from, with every other one beside it.
///
/// # Errors
///
/// [`Unknown`]: no GUID said, none of the machine's partitions carrying
/// it, none on the root's disks, or more than one there.
pub fn started(root: &Path) -> Result<Started, Unknown> {
    let uuid = loader_partition(root)
        .ok_or(Unknown::Unsaid)?
        .to_ascii_lowercase();
    let carriers: Vec<Carrier> = known_by(root, &uuid)
        .into_iter()
        .map(|device| Carrier::of(root, device))
        .collect();
    if carriers.is_empty() {
        return Err(Unknown::Partition(uuid));
    }
    let disks = root_disks(root);
    let (own, others): (Vec<Carrier>, Vec<Carrier>) = carriers.into_iter().partition(|carrier| {
        carrier
            .disk
            .as_ref()
            .is_some_and(|disk| disks.contains(disk))
    });
    match own.as_slice() {
        [] => Err(Unknown::Disk {
            esp: others
                .iter()
                .map(|carrier| carrier.disk.clone().unwrap_or_else(|| carrier.name()))
                .collect::<Vec<_>>()
                .join(", "),
            root: if disks.is_empty() {
                "no disk found".to_owned()
            } else {
                disks.join(", ")
            },
        }),
        [esp] => Ok(Started {
            uuid,
            partition: esp.name(),
            disk: esp.disk.clone().unwrap_or_default(),
            device: esp.device.clone(),
            others: others.iter().map(Carrier::name).collect(),
        }),
        several => Err(Unknown::Ambiguous {
            uuid,
            count: several.len() + others.len(),
            partitions: several
                .iter()
                .map(Carrier::name)
                .collect::<Vec<_>>()
                .join(", "),
        }),
    }
}

/// A partition udev knows by the GUID: its device's numbers, and where the
/// kernel shows it, its name and its disk.
#[derive(Debug)]
struct Carrier {
    device: String,
    named: Option<String>,
    disk: Option<String>,
}

impl Carrier {
    /// The partition whose device's numbers are `device`, as the kernel
    /// keeps it under `root`: `/sys/dev/block/<major>:<minor>`, a link to
    /// its directory below its disk's.
    fn of(root: &Path, device: String) -> Self {
        let named = std::fs::read_link(root.join("sys/dev/block").join(&device))
            .ok()
            .and_then(|link| {
                link.file_name()
                    .map(|name| name.to_string_lossy().into_owned())
            })
            .filter(|name| is_partition(root, name));
        let disk = named.as_deref().and_then(|name| disk_of(root, name));
        Self {
            device,
            named,
            disk,
        }
    }

    /// Its name, or where the kernel shows none, udev's record's: `b8:17`.
    fn name(&self) -> String {
        self.named
            .clone()
            .unwrap_or_else(|| format!("b{}", self.device))
    }
}

/// The GUID `LoaderDevicePartUUID` holds under `root`, by the one reader
/// of the firmware's variables: its text ([`atomos_uefi_variables::Value::text`]).
fn loader_partition(root: &Path) -> Option<String> {
    let text = Variables::under(root)
        .read(&Variable::LOADER_DEVICE_PART_UUID)
        .ok()??
        .text()?;
    (!text.is_empty()).then_some(text)
}

/// The numbers, `major:minor`, of every block device udev's records under
/// `root` know by the partition GUID `uuid`, in the order of their names.
fn known_by(root: &Path, uuid: &str) -> Vec<String> {
    let line = format!("{PART_ENTRY_UUID}{uuid}");
    let Ok(records) = std::fs::read_dir(root.join(crate::graphics::UDEV_DATA)) else {
        return Vec::new();
    };
    let mut known: Vec<String> = records
        .flatten()
        .filter_map(|record| {
            let name = record.file_name().to_string_lossy().into_owned();
            let device = name.strip_prefix('b')?.to_owned();
            std::fs::read_to_string(record.path())
                .is_ok_and(|text| text.lines().any(|said| said.eq_ignore_ascii_case(&line)))
                .then_some(device)
        })
        .collect();
    known.sort();
    known
}

/// Whether the block device `name` is a partition, as the kernel says
/// under `root`.
fn is_partition(root: &Path, name: &str) -> bool {
    root.join("sys/class/block")
        .join(name)
        .join("partition")
        .is_file()
}

/// The disk the block device `name` is: itself where it is a whole disk,
/// and where it is a partition (`sda1`) the disk it is on, by its link in
/// `/sys/class/block` under `root`.
fn disk_of(root: &Path, name: &str) -> Option<String> {
    if !is_partition(root, name) {
        return Some(name.to_owned());
    }
    let link = std::fs::read_link(root.join("sys/class/block").join(name)).ok()?;
    let mut parts: Vec<String> = link
        .components()
        .map(|part| part.as_os_str().to_string_lossy().into_owned())
        .collect();
    parts.pop()?;
    parts.pop()
}

/// The disks the running root -- the device-mapper's [`ROOT`] -- is read
/// from, under `root`, in the order of their names.
fn root_disks(root: &Path) -> Vec<String> {
    let names = |directory: &Path| -> Vec<String> {
        std::fs::read_dir(directory).map_or_else(
            |_| Vec::new(),
            |entries| {
                entries
                    .flatten()
                    .map(|entry| entry.file_name().to_string_lossy().into_owned())
                    .collect()
            },
        )
    };
    let block = root.join("sys/block");
    let mut disks: Vec<String> = names(&block)
        .into_iter()
        .filter(|name| {
            name.starts_with("dm-")
                && std::fs::read_to_string(block.join(name).join("dm/name"))
                    .is_ok_and(|named| named.trim() == ROOT)
        })
        .flat_map(|name| names(&block.join(name).join("slaves")))
        .filter_map(|slave| disk_of(root, &slave))
        .collect();
    disks.sort();
    disks.dedup();
    disks
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_uefi_identifiers::Variable;
    use atomos_uefi_variables::EFIVARS;

    use super::{Started, Unknown, started};
    use crate::disk::tests::{link, put};

    /// Where efivarfs shows the variable systemd-stub sets, below the root:
    /// the partition's GUID as UTF-16 text, behind four bytes of attributes.
    fn loader_device_part_uuid() -> String {
        format!(
            "{}/{}",
            EFIVARS.trim_start_matches('/'),
            Variable::LOADER_DEVICE_PART_UUID
        )
    }

    /// The GUID the boot loader names, as it writes it.
    const NAMED: &str = "3B599EEF-711F-4E85-848C-AEAF99AFC259";

    /// [`NAMED`] in small letters, as udev and the judgement say it.
    const SAID: &str = "3b599eef-711f-4e85-848c-aeaf99afc259";

    /// `LoaderDevicePartUUID` holding `text`, as efivarfs shows it.
    fn loader(root: &Path, text: &str) {
        let mut bytes = vec![6, 0, 0, 0];
        bytes.extend(text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
        put(root, &loader_device_part_uuid(), &bytes);
    }

    /// The block device `name` of `disk`, behind `device`'s path, as the
    /// kernel keeps it -- a partition unless it is the disk -- found by
    /// its name and, where it has `numbers`, by them; and udev's record of
    /// it, carrying `uuid` where it is given.
    fn block(root: &Path, disk: &str, name: &str, numbers: &str, uuid: Option<&str>) {
        let kept = if name == disk {
            format!("sys/devices/pci0000:00/{disk}-host/block/{disk}")
        } else {
            format!("sys/devices/pci0000:00/{disk}-host/block/{disk}/{name}")
        };
        if name != disk {
            put(root, &format!("{kept}/partition"), b"1\n");
        }
        put(
            root,
            &format!("{kept}/dev"),
            format!("{numbers}\n").as_bytes(),
        );
        link(root, &kept, &format!("sys/class/block/{name}"));
        link(root, &kept, &format!("sys/dev/block/{numbers}"));
        if let Some(uuid) = uuid {
            put(
                root,
                &format!("run/udev/data/b{numbers}"),
                format!("S:disk/by-partuuid/{uuid}\nE:ID_PART_ENTRY_UUID={uuid}\n").as_bytes(),
            );
        }
    }

    /// The verity device `root` read from `slaves`.
    fn read_from(root: &Path, slaves: &[&str]) {
        put(root, "sys/block/dm-0/dm/name", b"root\n");
        for slave in slaves {
            put(root, &format!("sys/block/dm-0/slaves/{slave}"), b"");
        }
        put(root, "sys/block/dm-1/dm/name", b"other\n");
        put(root, "sys/block/dm-1/slaves/sdb2", b"");
    }

    /// A machine started from `sda`, its ESP `sda1` and its root read from
    /// `sda5` and `sda6`, as the test laptop is.
    fn a_machine() -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        loader(root, NAMED);
        block(root, "sda", "sda", "8:0", None);
        block(root, "sda", "sda1", "8:1", Some(SAID));
        block(root, "sda", "sda5", "8:5", None);
        block(root, "sda", "sda6", "8:6", None);
        read_from(root, &["sda5", "sda6"]);
        directory
    }

    /// What [`started`] says of [`a_machine`]: its ESP `sda1`, and `others`
    /// beside it.
    fn its_own(others: &[&str]) -> Started {
        Started {
            uuid: SAID.to_owned(),
            partition: "sda1".to_owned(),
            disk: "sda".to_owned(),
            device: "8:1".to_owned(),
            others: others.iter().map(|other| (*other).to_owned()).collect(),
        }
    }

    /// Verifies: REQ-BOOT-269. Technique: example. Oracle: decision 0067,
    /// amended 2026-12-31: the ESP on the disk the root is read from.
    #[test]
    fn the_esp_is_the_one_carrier_of_the_guid_on_the_disk_the_root_is_read_from() {
        let machine = a_machine();
        assert_eq!(started(machine.path()), Ok(its_own(&[])));
        // A root read from the whole disk, no partition between: that disk.
        let whole = a_machine();
        std::fs::remove_dir_all(whole.path().join("sys/block/dm-0/slaves")).expect("removed");
        put(whole.path(), "sys/block/dm-0/slaves/sda", b"");
        assert_eq!(started(whole.path()), Ok(its_own(&[])));
    }

    /// Verifies: REQ-BOOT-269. Technique: example, of attack-r42's stick
    /// on the next port and on the one before -- `sdb` and `sdc` -- an SD
    /// card, and a record the kernel shows no device for. Oracle: the
    /// requirement: the carrier on the root's disk is the ESP whatever
    /// another carries, and every other one is named, whatever udev's
    /// link names.
    #[test]
    fn a_partition_on_another_disk_carrying_the_guid_is_named_beside_the_esp_never_taken_for_it() {
        let machine = a_machine();
        let root = machine.path();
        block(root, "sdb", "sdb1", "8:17", Some(SAID));
        // udev's link names the stick, the one it saw last.
        link(root, "dev/sdb1", &format!("dev/disk/by-partuuid/{SAID}"));
        assert_eq!(started(root), Ok(its_own(&["sdb1"])));
        block(
            root,
            "mmcblk0",
            "mmcblk0p1",
            "179:1",
            Some(&NAMED.to_ascii_lowercase()),
        );
        put(
            root,
            "run/udev/data/b259:9",
            format!("E:ID_PART_ENTRY_UUID={NAMED}\n").as_bytes(),
        );
        assert_eq!(started(root), Ok(its_own(&["mmcblk0p1", "b259:9", "sdb1"])));
    }

    /// Verifies: REQ-BOOT-269. Technique: equivalence partitioning of what
    /// leaves the ESP unknown. Oracle: the requirement, and decision 0067:
    /// never another disk's ESP, never one of two on the root's disks.
    #[test]
    fn an_esp_on_no_disk_of_the_root_or_on_two_of_them_or_unnamed_is_not_known() {
        let unknown = |change: fn(&Path)| {
            let machine = a_machine();
            change(machine.path());
            started(machine.path()).expect_err("not known")
        };
        assert_eq!(
            unknown(
                |root| std::fs::remove_file(root.join(loader_device_part_uuid())).expect("removed")
            ),
            Unknown::Unsaid
        );
        assert_eq!(unknown(|root| loader(root, "")), Unknown::Unsaid);
        assert_eq!(
            unknown(|root| put(root, &loader_device_part_uuid(), [6, 0])),
            Unknown::Unsaid
        );
        assert_eq!(
            unknown(|root| loader(root, "0000-NONE")),
            Unknown::Partition("0000-none".to_owned())
        );
        assert_eq!(
            unknown(|root| std::fs::remove_dir_all(root.join("run/udev/data")).expect("removed")),
            Unknown::Partition(SAID.to_owned())
        );
        // The root read from another disk: the machine started from a stick.
        let elsewhere = unknown(|root| {
            std::fs::remove_dir_all(root.join("sys/block/dm-0/slaves")).expect("removed");
            block(root, "nvme0n1", "nvme0n1p2", "259:2", None);
            put(root, "sys/block/dm-0/slaves/nvme0n1p2", b"");
        });
        assert_eq!(
            elsewhere,
            Unknown::Disk {
                esp: "sda".to_owned(),
                root: "nvme0n1".to_owned()
            }
        );
        assert!(
            elsewhere
                .to_string()
                .starts_with("the boot loader's ESP is on sda, the running root on nvme0n1"),
            "{elsewhere}"
        );
        assert_eq!(
            unknown(|root| std::fs::remove_dir_all(root.join("sys/block/dm-0")).expect("removed")),
            Unknown::Disk {
                esp: "sda".to_owned(),
                root: "no disk found".to_owned()
            }
        );
        // No block device the kernel shows: no disk the root is read from.
        assert_eq!(
            unknown(|root| std::fs::remove_dir_all(root.join("sys/block")).expect("removed")),
            Unknown::Disk {
                esp: "sda".to_owned(),
                root: "no disk found".to_owned()
            }
        );
        // A record the kernel shows no device for is on no disk of the root.
        assert_eq!(
            unknown(|root| std::fs::remove_file(root.join("sys/dev/block/8:1")).expect("removed")),
            Unknown::Disk {
                esp: "b8:1".to_owned(),
                root: "sda".to_owned()
            }
        );
        // A whole disk carrying the GUID is no partition of it.
        assert_eq!(
            unknown(|root| {
                std::fs::remove_file(root.join("run/udev/data/b8:1")).expect("removed");
                put(
                    root,
                    "run/udev/data/b8:0",
                    format!("E:ID_PART_ENTRY_UUID={SAID}\n").as_bytes(),
                );
            }),
            Unknown::Disk {
                esp: "b8:0".to_owned(),
                root: "sda".to_owned()
            }
        );
        let twice = unknown(|root| block(root, "sda", "sda2", "8:2", Some(SAID)));
        assert_eq!(
            twice,
            Unknown::Ambiguous {
                uuid: SAID.to_owned(),
                count: 2,
                partitions: "sda1, sda2".to_owned()
            }
        );
        assert!(
            twice.to_string().contains("udev knows 2 partitions"),
            "{twice}"
        );
    }
}
