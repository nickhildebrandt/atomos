// SPDX-License-Identifier: Apache-2.0

//! The system disk's reads, as the kernel counts them: how often it was
//! read and how long its reads took (`/sys/block/<disk>/stat`, the
//! kernel's `Documentation/block/stat.rst`), read just before a lid closes
//! and once the resume is recorded, so that a slow closing says whether the
//! disk was the cause (decision 0400). A disk may sleep inside itself where
//! the kernel cannot see it -- the test laptop's USB SSD answered its first
//! read after 45 idle minutes in about 880 ms (2026-12-26) -- and then the
//! read time says it, as the way to sleep held in memory reads nothing.
//!
//! The system disk is the one the system was read from: atomos-init names
//! its slot's partition in `/run/systemd/volatile-root`, a link to the
//! partition's device, and the disk is the partition's parent in sysfs.

use std::path::Path;

use crate::machine::Machine;

/// The link atomos-init makes to the partition the system was read from.
pub const VOLATILE_ROOT: &str = "/run/systemd/volatile-root";

/// A disk's reads: how many it completed, and the milliseconds they took
/// together, as the kernel counts them from its boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reads {
    /// Reads completed (the first field).
    pub count: u64,
    /// Milliseconds spent reading (the fourth field).
    pub milliseconds: u64,
}

impl Reads {
    /// What was read from `self` to `later`.
    #[must_use]
    pub fn since(self, later: Self) -> Self {
        Self {
            count: later.count.saturating_sub(self.count),
            milliseconds: later.milliseconds.saturating_sub(self.milliseconds),
        }
    }
}

atomos_error::error! {
    /// Why the system disk's reads were not read.
    #[derive(Debug)]
    pub enum Unread {
        /// The link to the system's partition could not be read.
        #[error("{VOLATILE_ROOT} could not be read")]
        Linked(#[source] std::io::Error),
        /// The link names no device by its file name.
        #[error("{VOLATILE_ROOT} names no device: {0:?}")]
        Unnamed(String),
        /// The device is not in sysfs.
        #[error("{0} is not in sysfs's block devices")]
        Unknown(String),
        /// The disk's statistics could not be read.
        #[error(transparent)]
        Machine(#[from] crate::machine::Error),
        /// They hold fewer fields than the kernel writes.
        #[error("/sys/block/{0}/stat holds no reads and read time")]
        Short(String),
    }
}

/// The name of the disk `machine`'s system was read from: `sda` for
/// `/dev/sda2`, the partition's own name where it is a whole disk.
///
/// # Errors
///
/// [`Unread`].
pub fn system(machine: &Machine) -> Result<String, Unread> {
    let target = std::fs::read_link(machine.path(VOLATILE_ROOT)).map_err(Unread::Linked)?;
    let named = target
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| Unread::Unnamed(target.display().to_string()))?
        .to_owned();
    // The device by its number, `/dev/block/253:2`, as systemd links a
    // mapped root, or by its name, `/dev/sda2`.
    let mut partition = if named.contains(':') {
        std::fs::read_link(machine.path(&format!("/sys/dev/block/{named}")))
            .ok()
            .and_then(|device| {
                device
                    .file_name()
                    .and_then(|name| name.to_str())
                    .map(str::to_owned)
            })
            .ok_or_else(|| Unread::Unknown(named.clone()))?
    } else {
        named
    };
    // A mapped device -- dm-verity's over the slot, a crypt's -- is read
    // from what lies beneath it: its first device beneath (`slaves/`),
    // down to one that maps nothing. The kernel stacks mappings a few
    // deep; eight is past any atomos makes.
    for _ in 0..8 {
        let Some(beneath) = machine
            .names(&format!("/sys/class/block/{partition}/slaves"))
            .into_iter()
            .next()
        else {
            break;
        };
        partition = beneath;
    }
    let class = machine.path(&format!("/sys/class/block/{partition}"));
    let device = std::fs::read_link(&class).map_err(|_| Unread::Unknown(partition.clone()))?;
    // `../../devices/.../block/sda/sda2` for a partition, `.../block/sda`
    // for a disk: a partition is the one with a `partition` file.
    if class.join("partition").exists() {
        return device
            .parent()
            .and_then(Path::file_name)
            .and_then(|name| name.to_str())
            .map(str::to_owned)
            .ok_or(Unread::Unknown(partition));
    }
    Ok(partition)
}

/// The reads of `disk` on `machine` so far.
///
/// # Errors
///
/// [`Unread`].
pub fn reads(machine: &Machine, disk: &str) -> Result<Reads, Unread> {
    stat(&machine.text(&format!("/sys/block/{disk}/stat"))?, disk)
}

/// The reads `text`, the disk `disk`'s statistics as the kernel writes
/// them, says.
///
/// # Errors
///
/// [`Unread::Short`] where it holds fewer than four numbers before
/// anything else.
pub fn stat(text: &str, disk: &str) -> Result<Reads, Unread> {
    let fields: Vec<u64> = text
        .split_whitespace()
        .map_while(|field| field.parse().ok())
        .collect();
    match fields.as_slice() {
        [count, _, _, milliseconds, ..] => Ok(Reads {
            count: *count,
            milliseconds: *milliseconds,
        }),
        _ => Err(Unread::Short(disk.to_owned())),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{Reads, Unread, reads, system};
    use crate::machine::Machine;

    /// A machine whose system was read from `partition` of the disk `disk`
    /// (none for a whole disk), its statistics `stat`.
    fn laid(disk: &str, partition: Option<&str>, stat: &str) -> (tempfile::TempDir, Machine) {
        let root = tempfile::tempdir().expect("a root");
        let machine = lay(root.path(), disk, partition, stat);
        (root, machine)
    }

    /// The system disk of [`laid`] laid under `root`, beside what else a
    /// test lays there: the lid's claim's machine.
    pub(crate) fn lay(
        root: &std::path::Path,
        disk: &str,
        partition: Option<&str>,
        stat: &str,
    ) -> Machine {
        let at = |path: &str| root.join(path.trim_start_matches('/'));
        let device = partition.unwrap_or(disk);
        let sysfs = match partition {
            Some(partition) => format!("/sys/devices/pci0000:00/block/{disk}/{partition}"),
            None => format!("/sys/devices/pci0000:00/block/{disk}"),
        };
        std::fs::create_dir_all(at(&sysfs)).expect("the device");
        if partition.is_some() {
            std::fs::write(at(&format!("{sysfs}/partition")), "2\n").expect("its number");
        }
        std::fs::create_dir_all(at("/sys/class/block")).expect("the class");
        std::os::unix::fs::symlink(
            format!(
                "../../devices/pci0000:00/block/{disk}/{}",
                partition.unwrap_or("")
            )
            .trim_end_matches('/'),
            at(&format!("/sys/class/block/{device}")),
        )
        .expect("linked");
        std::fs::create_dir_all(at(&format!("/sys/block/{disk}"))).expect("the disk");
        std::fs::write(at(&format!("/sys/block/{disk}/stat")), stat).expect("its stat");
        std::fs::create_dir_all(at("/run/systemd")).expect("/run");
        std::os::unix::fs::symlink(format!("/dev/{device}"), at("/run/systemd/volatile-root"))
            .expect("linked");
        Machine::under(root)
    }

    /// A disk's statistics as the kernel writes them: 25,013 reads, 8,803 ms
    /// of them.
    pub(crate) const STAT: &str = "    25013     8811  2716486     8803     1934     2271   135104     2236        0    12040    11040        0        0        0        0      166      239\n";

    #[test]
    fn the_system_disk_is_the_parent_of_the_slot_s_partition_and_its_reads_are_read() {
        let (_root, machine) = laid("sda", Some("sda2"), STAT);
        assert_eq!(system(&machine).expect("the disk"), "sda");
        assert_eq!(
            reads(&machine, "sda").expect("its reads"),
            Reads {
                count: 25_013,
                milliseconds: 8_803
            }
        );
    }

    #[test]
    fn a_system_read_through_a_mapping_names_the_disk_beneath_it() {
        // As atomos-init's root is: `/dev/block/253:2`, dm-verity's device,
        // over the slot's data and hash partitions of one disk.
        let (root, machine) = laid("vda", Some("vda3"), STAT);
        let at = |path: &str| root.path().join(path.trim_start_matches('/'));
        std::fs::create_dir_all(at("/sys/devices/virtual/block/dm-2/slaves")).expect("the map");
        for beneath in ["vda3", "vda4"] {
            std::os::unix::fs::symlink(
                format!("../../../../pci0000:00/block/vda/{beneath}"),
                at(&format!("/sys/devices/virtual/block/dm-2/slaves/{beneath}")),
            )
            .expect("beneath");
        }
        std::os::unix::fs::symlink(
            "../../devices/virtual/block/dm-2",
            at("/sys/class/block/dm-2"),
        )
        .expect("its class");
        std::fs::create_dir_all(at("/sys/dev/block")).expect("the numbers");
        std::os::unix::fs::symlink(
            "../../devices/virtual/block/dm-2",
            at("/sys/dev/block/253:2"),
        )
        .expect("its number");
        std::fs::remove_file(at("/run/systemd/volatile-root")).expect("taken away");
        std::os::unix::fs::symlink("/dev/block/253:2", at("/run/systemd/volatile-root"))
            .expect("linked");
        assert_eq!(system(&machine).expect("the disk"), "vda");
        // A number sysfs does not know is named.
        std::fs::remove_file(at("/sys/dev/block/253:2")).expect("taken away");
        assert!(matches!(system(&machine), Err(Unread::Unknown(name)) if name == "253:2"));
    }

    #[test]
    fn a_system_read_from_a_whole_disk_names_that_disk() {
        let (_root, machine) = laid("vda", None, STAT);
        assert_eq!(system(&machine).expect("the disk"), "vda");
    }

    #[test]
    fn what_cannot_be_read_says_which_file_it_was() {
        let root = tempfile::tempdir().expect("a root");
        let machine = Machine::under(root.path());
        assert!(matches!(system(&machine), Err(Unread::Linked(_))));
        let (_root, machine) = laid("sda", Some("sda2"), "    25013     8811\n");
        assert!(matches!(reads(&machine, "sda"), Err(Unread::Short(disk)) if disk == "sda"));
        assert!(matches!(reads(&machine, "sdb"), Err(Unread::Machine(_))));
        let (other, machine) = laid("sda", Some("sda2"), STAT);
        std::fs::remove_file(other.path().join("sys/class/block/sda2")).expect("taken away");
        assert!(matches!(system(&machine), Err(Unread::Unknown(name)) if name == "sda2"));
        std::fs::remove_file(other.path().join("run/systemd/volatile-root")).expect("taken away");
        std::os::unix::fs::symlink("/", other.path().join("run/systemd/volatile-root"))
            .expect("linked");
        assert!(matches!(system(&machine), Err(Unread::Unnamed(_))));
    }

    #[test]
    fn what_was_read_between_two_readings_is_their_difference() {
        let before = Reads {
            count: 10,
            milliseconds: 100,
        };
        let after = Reads {
            count: 21,
            milliseconds: 965,
        };
        assert_eq!(
            before.since(after),
            Reads {
                count: 11,
                milliseconds: 865
            }
        );
        assert_eq!(
            after.since(before),
            Reads {
                count: 0,
                milliseconds: 0
            }
        );
    }
}
