// SPDX-License-Identifier: Apache-2.0

//! What the kernel knows of the disk an installation goes beside another
//! system on: the partitions it has of it -- the ESP among them, and none
//! where the slots go -- and the ESP's own device, admitted for this alone
//! ([`EspExclusive`]). The kernel counts a partition in units of 512 bytes
//! whatever the disk's logical sectors are; the plan counts in the disk's
//! own, and the two are held to each other in bytes
//! ([decision 0133](../../../../../docs/decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md)).

use std::fs::File;
use std::path::Path;

use anyhow::Error;
use atomos_fat::medium::Medium;
use atomos_init::direct::{self, Alignment, Direct};
use atomos_installer::admission::{Disk, EspExclusive, Found};
use atomos_quantity_notation::{Notation, Stored};
use atomos_syscall::fs::OFlags;

use super::Plan;

/// The ESP of `disk`, the partition the kernel lists as `numbers`, found
/// by them under `nodes` -- the link there followed -- and admitted as an
/// [`EspExclusive`] by what was opened, as `mounts` says what is mounted:
/// opened for this alone, and past the cache as every device is
/// ([`direct::device_past_the_cache`]), with how that is aligned. Nothing
/// where the kernel has no device for it, and the ESP is written through
/// the whole disk, past its cache too -- refused where it is mounted all
/// the same.
///
/// # Errors
///
/// A name under `nodes` that cannot be looked at, or what the admission
/// refuses: another device than the one listed, the ESP mounted or held.
pub(super) fn esp_device(
    disk: &Path,
    numbers: Option<(u32, u32)>,
    (nodes, mounts): (&Path, &[atomos_mounts::Mount]),
) -> Result<Option<(File, Alignment)>, Error> {
    let Some((major, minor)) = numbers else {
        return Ok(None);
    };
    let esp = EspExclusive {
        disk,
        numbers: (major, minor),
        mounts,
    };
    let node = nodes.join(format!("{major}:{minor}"));
    let Some(found) = Found::opened(&node, OFlags::empty())? else {
        // No device to hold it by: written through the whole disk, and
        // refused all the same where it is mounted.
        atomos_installer::device::esp_unmounted(&esp)?;
        return Ok(None);
    };
    let admitted = found.of(&esp, None)?;
    let device = admitted.is_device();
    let file = match admitted.disk {
        Disk::Device(file) | Disk::FileStandIn(file) => file,
    };
    let alignment = direct::device_past_the_cache(&file, device, &node)?;
    Ok(Some((file, alignment)))
}

/// The ESP's own partition read and written as it was opened
/// ([`esp_device`]), where there is one.
pub(super) fn esp_direct(esp: Option<&(File, Alignment)>) -> Option<Direct<'_>> {
    esp.map(|(file, alignment)| Direct::new(file, *alignment))
}

/// The ESP of `plan`, through its own partition's device where there is
/// one, otherwise through the whole `disk`: the medium and where on it the
/// ESP begins.
pub(super) fn esp_medium<'a>(
    disk: &'a Direct<'a>,
    partition: Option<&'a Direct<'a>>,
    plan: &Plan,
) -> (&'a dyn Medium, u64) {
    match partition {
        Some(partition) => (partition, 0),
        None => (disk, plan.bytes(plan.esp.0)),
    }
}

/// The partitions the kernel knows of the disk of these `numbers` at `at`,
/// as `devices` names them, held to `plan`: refused where one lies where
/// the slots go, a table the kernel has not read again. The numbers of the
/// one where the plan's ESP starts, where the kernel has a partition there;
/// whether it may be written is its admission's ([`esp_device`]).
pub(super) fn esp_known(
    at: &Path,
    ((major, minor), plan): ((u32, u32), &Plan),
    devices: &Path,
) -> Result<Option<(u32, u32)>, Error> {
    let disk = devices.join(format!("{major}:{minor}"));
    // In bytes: the kernel says where a partition starts, and how large it
    // is, in units of 512 bytes whatever the disk's own sectors are, and
    // the plan counts in the disk's.
    let bytes = |entry: &std::fs::DirEntry, name: &str| {
        std::fs::read_to_string(entry.path().join(name))
            .ok()
            .and_then(|text| text.trim().parse::<u64>().ok())
            .map(|units| units * KERNEL_UNIT)
    };
    let (first, last) = (
        plan.bytes(plan.beside.slots[0].0),
        plan.bytes(plan.beside.slots[3].0 + plan.beside.slots[3].1),
    );
    let mut esp = None;
    for entry in std::fs::read_dir(disk).into_iter().flatten().flatten() {
        let (Some(start), Some(size)) = (bytes(&entry, "start"), bytes(&entry, "size")) else {
            continue;
        };
        if start < last && first < start + size {
            anyhow::bail!(
                "the kernel knows a partition, {}, from {} on, where the slots go on {}, which \
                 the table no longer holds, and nothing has been written: let it read the table \
                 again -- start the machine again -- first",
                entry.file_name().display(),
                Stored(start).exactly(&Notation::ENGLISH),
                at.display()
            );
        }
        if start == plan.bytes(plan.esp.0)
            && let Ok(dev) = std::fs::read_to_string(entry.path().join("dev"))
        {
            esp = numbers_of(&dev).or(esp);
        }
    }
    Ok(esp)
}

/// A device's numbers as the kernel writes them under `/sys`, `8:1`.
fn numbers_of(dev: &str) -> Option<(u32, u32)> {
    let (major, minor) = dev.trim().split_once(':')?;
    Some((major.parse().ok()?, minor.parse().ok()?))
}

/// The unit the kernel counts a partition's start and size in under
/// `/sys/class/block`: 512 bytes, whatever the disk's logical sectors are.
const KERNEL_UNIT: u64 = 512;

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::path::{Path, PathBuf};

    use atomos_init::direct::Alignment;

    use super::super::Plan;
    use super::super::tests::{
        ESP, SECTORS, THEIRS, a_disk_beside_another_system, a_disk_beside_another_system_in,
    };
    use super::{esp_device, esp_known};

    #[test]
    fn the_esp_is_the_partition_the_kernel_lists_where_the_table_puts_it() {
        // Partition of what the kernel lists of the disk: the ESP at its
        // byte, by its numbers, another partition beside it; nothing for
        // another disk, nor for numbers it does not write as numbers; and a
        // partition where the slots go refused. A partition named instead
        // of the disk is the disk's admission's (atomos_installer::device's
        // whole_disk), and a mounted ESP the ESP's (esp_device).
        let directory = tempfile::tempdir().expect("a directory");
        let disk = directory.path().join("disk.raw");
        std::fs::write(&disk, b"").expect("written");
        // The disk's partitions under its numbers, as /sys/dev/block links
        // a device's numbers to its directory -- whatever the path it was
        // reached by is named.
        let laid = directory.path().join("laid.raw");
        a_disk_beside_another_system(&laid, &[], "Basic data partition");
        let plan = Plan::of(
            &File::open(&laid).expect("opened"),
            SECTORS * 512,
            atomos_boot_disk::sector::Size::Bytes512,
        )
        .expect("a plan");
        let block = directory.path().join("block");
        let partition = |name: &str, place: (u64, u64), dev: &str| {
            as_the_kernel_knows_it(&block, name, place, dev);
        };
        partition("sda1", ESP, "8:1");
        partition("sda2", THEIRS, "8:2");
        std::fs::create_dir_all(block.join("8:0/queue")).expect("not a partition");
        assert_eq!(
            esp_known(&disk, ((8, 0), &plan), &block).expect("the ESP"),
            Some((8, 1)),
            "another partition beside it, and the ESP's numbers"
        );
        assert_eq!(
            esp_known(&disk, ((8, 16), &plan), &block).expect("another disk's"),
            None
        );
        partition("sda1", ESP, "eight:one");
        assert_eq!(
            esp_known(&disk, ((8, 0), &plan), &block).expect("no numbers"),
            None
        );
        // A partition the kernel still knows where the slots go.
        partition("sda3", (plan.beside.slots[2].0, 8), "8:3");
        let stale = esp_known(&disk, ((8, 0), &plan), &block).expect_err("stale");
        let said = stale.to_string();
        assert!(
            said.starts_with("the kernel knows a partition, sda3, from ")
                && said.contains(&format!(
                    "\u{a0}GB ({} bytes) on, where the slots go on ",
                    plan.bytes(plan.beside.slots[2].0)
                )),
            "{}",
            atomos_error::said(stale.as_ref())
        );
    }

    /// The partition `name` of the disk 8:0 under `block`, as the kernel
    /// says it there: where it starts and how large it is, in units of 512
    /// bytes, and its numbers.
    fn as_the_kernel_knows_it(block: &Path, name: &str, (start, size): (u64, u64), dev: &str) {
        let at = block.join("8:0").join(name);
        std::fs::create_dir_all(&at).expect("made");
        std::fs::write(at.join("start"), format!("{start}\n")).expect("written");
        std::fs::write(at.join("size"), format!("{size}\n")).expect("written");
        std::fs::write(at.join("dev"), format!("{dev}\n")).expect("written");
    }

    /// The device of `numbers` mounted at `/boot/efi`.
    fn mounted_at_boot_efi((major, minor): (u32, u32)) -> atomos_mounts::Mount {
        atomos_mounts::Mount {
            id: 1,
            device: format!("{major}:{minor}"),
            root: PathBuf::from("/"),
            point: PathBuf::from("/boot/efi"),
            options: Vec::new(),
            kind: "vfat".to_owned(),
            source: "/dev/sda1".into(),
            file_system_options: vec!["rw".to_owned()],
        }
    }

    #[test]
    fn on_a_disk_of_4096_byte_sectors_the_kernel_s_partitions_are_held_to_the_plan_in_bytes() {
        // On a disk of 4096-byte sectors the kernel still counts in 512
        // bytes: the ESP found by its byte, the other system's partition
        // below the slots, and one where the slots go refused (decision
        // 0133).
        let directory = tempfile::tempdir().expect("a directory");
        let disk = directory.path().join("disk.raw");
        let block = directory.path().join("block");
        as_the_kernel_knows_it(&block, "sda1", ESP, "8:1");
        as_the_kernel_knows_it(&block, "sda2", THEIRS, "8:2");
        let large = directory.path().join("large.raw");
        a_disk_beside_another_system_in(
            &large,
            (&[], "Basic data partition"),
            atomos_boot_disk::sector::Size::Bytes4096,
        );
        let plan = Plan::of(
            &File::open(&large).expect("opened"),
            SECTORS * 512,
            atomos_boot_disk::sector::Size::Bytes4096,
        )
        .expect("a plan in 4096-byte sectors");
        assert_eq!(plan.esp.0, ESP.0 / 8, "counted in the disk's sectors");
        assert_eq!(
            esp_known(&disk, ((8, 0), &plan), &block).expect("the ESP"),
            Some((8, 1)),
            "the ESP found by its byte, the other system's partition below the slots"
        );
        as_the_kernel_knows_it(&block, "sda3", (plan.beside.slots[2].0 * 8, 64), "8:3");
        assert!(
            esp_known(&disk, ((8, 0), &plan), &block)
                .expect_err("stale")
                .to_string()
                .contains("where the slots go"),
        );
    }

    #[test]
    fn the_esp_s_own_device_is_admitted_for_this_alone_by_what_was_opened() {
        // Partition of what is at the ESP's numbers: nothing listed or
        // nothing there (written through the whole disk), a file standing
        // for it, what is no partition, and -- where this machine has a
        // disk -- a device that is not the one the numbers name, the ESP
        // mounted, and one this user may not open alone.
        let directory = tempfile::tempdir().expect("a directory");
        let nodes = directory.path();
        let disk = Path::new("/dev/sdz");
        let admitted =
            |numbers, mounts: &[atomos_mounts::Mount]| esp_device(disk, numbers, (nodes, mounts));
        let said = |numbers, mounts: &[atomos_mounts::Mount]| {
            atomos_error::said(
                admitted(Some(numbers), mounts)
                    .map(drop)
                    .expect_err("refused")
                    .as_ref(),
            )
        };
        assert!(admitted(None, &[]).expect("none").is_none());
        assert!(admitted(Some((8, 1)), &[]).expect("no node").is_none());
        // No node, and the ESP mounted: written through the whole disk it
        // would be written beneath its filesystem all the same.
        let refused = said((8, 1), &[mounted_at_boot_efi((8, 1))]);
        assert!(
            refused.starts_with(
                "the ESP of /dev/sdz is mounted at /boot/efi, and nothing has been written"
            ),
            "{refused}"
        );
        std::fs::write(nodes.join("8:1"), [0u8; 4096]).expect("a node");
        // A file where a device is: through the cache, aligned to nothing;
        // a device goes past it as `direct::device_past_the_cache` says.
        let (opened, alignment) = admitted(Some((8, 1)), &[])
            .expect("opened")
            .expect("a device");
        assert_eq!(alignment, Alignment::CACHED);
        let flags = atomos_syscall::fs::fcntl_getfl(&opened).expect("its flags");
        assert!(
            !flags.contains(atomos_syscall::fs::OFlags::DIRECT),
            "{flags:?}"
        );
        std::fs::create_dir(nodes.join("8:2")).expect("no device");
        assert!(said((8, 2), &[]).contains("is neither a disk nor a file"));
        let Some(device) = atomos_testkit::disks::a_disk_of_this_machine() else {
            return;
        };
        let rdev =
            std::os::unix::fs::MetadataExt::rdev(&std::fs::metadata(&device).expect("there"));
        let numbers = (
            atomos_syscall::fs::major(rdev),
            atomos_syscall::fs::minor(rdev),
        );
        // What the ESP's name leads to now is another device than the one
        // the kernel listed there: what was opened is told by its numbers.
        let other = (numbers.0, numbers.1 + 1);
        let link = |numbers: (u32, u32)| {
            std::os::unix::fs::symlink(&device, nodes.join(format!("{}:{}", numbers.0, numbers.1)))
                .expect("a link");
        };
        link(other);
        let refused = said(other, &[]);
        assert!(
            refused.starts_with(&format!(
                "{} is the block device {}:{}, not the ESP of /dev/sdz, which the kernel lists as \
                 {}:{}",
                nodes.join(format!("{}:{}", other.0, other.1)).display(),
                numbers.0,
                numbers.1,
                other.0,
                other.1
            )) && refused.contains("nothing has been written"),
            "{refused}"
        );
        link(numbers);
        let refused = said(numbers, &[mounted_at_boot_efi(numbers)]);
        assert!(
            refused.starts_with(
                "the ESP of /dev/sdz is mounted at /boot/efi, and nothing has been written"
            ),
            "{refused}"
        );
        // Opened alone only where this is not root: as root a disk of this
        // machine might be, and no test holds a real disk.
        if atomos_syscall::process::geteuid().is_root() {
            return;
        }
        let refused = said(numbers, &[]);
        assert!(
            refused.starts_with(&format!(
                "opening the ESP, {}",
                nodes.join(format!("{}:{}", numbers.0, numbers.1)).display()
            )),
            "{refused}"
        );
    }
}
