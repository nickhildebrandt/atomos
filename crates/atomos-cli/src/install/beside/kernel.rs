// SPDX-License-Identifier: Apache-2.0

//! What the kernel knows of the disk an installation goes beside another
//! system on: whether it is a whole disk, the partitions it has of it --
//! the ESP among them, and none where the slots go -- and the ESP's own
//! device, opened for this alone. The kernel counts a partition in units of
//! 512 bytes whatever the disk's logical sectors are; the plan counts in the
//! disk's own, and the two are held to each other in bytes
//! ([decision 0133](../../../../../docs/decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md)).

use std::fs::File;
use std::path::Path;

use anyhow::Error;

use super::Plan;
use crate::direct::{self, Alignment};

/// The ESP's own partition, by its `numbers` under `nodes`, opened for
/// this alone -- `O_EXCL`, which the kernel refuses where it is mounted or
/// another program holds it so -- and past the cache as every device is
/// ([`direct::device_past_the_cache`]), with how that is aligned; nothing
/// where the kernel has no device for it, and the ESP is written through
/// the whole disk, past its cache too.
pub(super) fn esp_device(
    numbers: Option<&str>,
    nodes: &Path,
) -> Result<Option<(File, Alignment)>, Error> {
    use std::os::unix::fs::{FileTypeExt as _, OpenOptionsExt as _};
    let Some(node) = numbers.map(|numbers| nodes.join(numbers)) else {
        return Ok(None);
    };
    // What the node is, as `Path::exists` asks it: none, where it cannot
    // be looked at.
    let Ok(found) = std::fs::metadata(&node) else {
        return Ok(None);
    };
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(atomos_syscall::fs::OFlags::EXCL.bits().cast_signed())
        .open(&node)
        .map_err(|error| held(&node, error))?;
    let alignment =
        direct::device_past_the_cache(&file, found.file_type().is_block_device(), &node)?;
    Ok(Some((file, alignment)))
}

/// Why the ESP's partition at `node` could not be opened for this alone:
/// held, where the kernel says it is busy.
fn held(node: &Path, error: std::io::Error) -> anyhow::Error {
    if error.raw_os_error() == Some(atomos_syscall_process::Errno::BUSY.raw_os_error()) {
        return anyhow::anyhow!(
            "the ESP, {}, is mounted or held by another program, and nothing has been written: \
             what is written beneath a filesystem in use its driver writes over again -- \
             unmount it, or close what holds it",
            node.display()
        );
    }
    anyhow::Error::new(error).context(format!("opening the ESP, {}", node.display()))
}

/// A disk that is a whole one: for the device opened at `at`, what the
/// kernel says of it under `devices` by its `numbers`; a file has neither.
/// Its sectors were held to the image's as it was opened
/// ([`crate::install::opened`]).
pub(super) fn whole_disk(
    at: &Path,
    (major, minor): (u32, u32),
    devices: &Path,
) -> Result<(), Error> {
    if devices
        .join(format!("{major}:{minor}"))
        .join("partition")
        .exists()
    {
        anyhow::bail!(
            "{} is a partition, and an installation beside another system is onto the whole \
             disk that holds it: name the disk",
            at.display()
        );
    }
    Ok(())
}

/// The partitions the kernel knows of the disk of these `numbers` at `at`,
/// as `devices` names them, held to `plan`: refused where the ESP is
/// mounted, as `mounts` says -- what is written beneath a mounted filesystem
/// is what its driver writes over again -- or where one lies where the
/// slots go, a table the kernel has not read again. Another partition of
/// the disk may be mounted: nothing of it is written. The ESP's numbers,
/// where the kernel has a partition for it.
pub(super) fn unmounted(
    at: &Path,
    ((major, minor), plan): ((u32, u32), &Plan),
    devices: &Path,
    mounts: &[atomos_mounts::Mount],
) -> Result<Option<String>, Error> {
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
    let mut numbers = Vec::new();
    for entry in std::fs::read_dir(disk).into_iter().flatten().flatten() {
        let (Some(start), Some(size)) = (bytes(&entry, "start"), bytes(&entry, "size")) else {
            continue;
        };
        if start < last && first < start + size {
            anyhow::bail!(
                "the kernel knows a partition, {}, from its mebibyte {} where the slots go on \
                 {}, which the table no longer holds, and nothing has been written: let it read \
                 the table again -- start the machine again -- first",
                entry.file_name().display(),
                start >> 20,
                at.display()
            );
        }
        if start == plan.bytes(plan.esp.0)
            && let Ok(dev) = std::fs::read_to_string(entry.path().join("dev"))
        {
            numbers.push(dev.trim().to_owned());
        }
    }
    let mounted = crate::device::mounted(&numbers, mounts);
    if !mounted.is_empty() {
        anyhow::bail!(
            "the ESP of {} is mounted at {}, and nothing has been written: unmount it first, as \
             what is written beneath a mounted filesystem its driver writes over again",
            at.display(),
            mounted.join(", ")
        );
    }
    Ok(numbers.pop())
}

/// The unit the kernel counts a partition's start and size in under
/// `/sys/class/block`: 512 bytes, whatever the disk's logical sectors are.
const KERNEL_UNIT: u64 = 512;

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::path::{Path, PathBuf};

    use super::super::Plan;
    use super::super::tests::{
        ESP, SECTORS, THEIRS, a_disk_beside_another_system, a_disk_beside_another_system_in,
    };
    use super::{esp_device, held, unmounted, whole_disk};
    use crate::direct::Alignment;

    #[test]
    fn a_partition_and_a_mounted_esp_are_refused() {
        let directory = tempfile::tempdir().expect("a directory");
        let disk = directory.path().join("disk.raw");
        std::fs::write(&disk, b"").expect("written");
        let devices = directory.path().join("devices");
        // A file's numbers are nought: what the kernel would say of a device
        // of those, written by hand.
        let sys = devices.join("0:0");
        whole_disk(&disk, (0, 0), &devices).expect("a file is a whole disk");
        std::fs::create_dir_all(&sys).expect("made");
        std::fs::write(sys.join("partition"), "1\n").expect("written");
        let partition = whole_disk(&disk, (0, 0), &devices).expect_err("a partition");
        assert!(
            partition.to_string().contains("is a partition"),
            "{}",
            atomos_error::said(partition.as_ref())
        );
        // The disk's partitions under its numbers, as /sys/dev/block links
        // a device's numbers to its directory -- whatever the path it was
        // reached by is named.
        let laid = directory.path().join("laid.raw");
        a_disk_beside_another_system(&laid, &[], "Basic data partition");
        let plan = Plan::of(
            &File::open(&laid).expect("opened"),
            SECTORS * 512,
            atomos_image::sector::Size::Bytes512,
        )
        .expect("a plan");
        let block = directory.path().join("block");
        let partition = |name: &str, place: (u64, u64), dev: &str| {
            as_the_kernel_knows_it(&block, name, place, dev);
        };
        partition("sda1", ESP, "8:1");
        partition("sda2", THEIRS, "8:2");
        std::fs::create_dir_all(block.join("8:0/queue")).expect("not a partition");
        let mounts = the_esp_and_another_mounted();
        assert_eq!(
            unmounted(&disk, ((8, 0), &plan), &block, &mounts[1..]).expect("not the ESP"),
            Some("8:1".to_owned()),
            "another partition mounted, and the ESP's numbers"
        );
        assert_eq!(
            unmounted(&disk, ((8, 16), &plan), &block, &mounts).expect("another disk's"),
            None
        );
        let mounted = unmounted(&disk, ((8, 0), &plan), &block, &mounts).expect_err("mounted");
        assert!(
            mounted.to_string().contains("mounted at /boot/efi"),
            "{}",
            atomos_error::said(mounted.as_ref())
        );
        // A partition the kernel still knows where the slots go.
        partition("sda3", (plan.beside.slots[2].0, 8), "8:3");
        let stale = unmounted(&disk, ((8, 0), &plan), &block, &[]).expect_err("stale");
        assert!(
            stale
                .to_string()
                .starts_with("the kernel knows a partition, sda3, from its mebibyte"),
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

    /// The ESP 8:1 mounted at `/boot/efi`, and the other system's 8:2.
    fn the_esp_and_another_mounted() -> [atomos_mounts::Mount; 2] {
        [
            atomos_mounts::Mount {
                id: 1,
                device: "8:1".to_owned(),
                root: std::path::PathBuf::from("/"),
                point: PathBuf::from("/boot/efi"),
                options: Vec::new(),
                kind: "vfat".to_owned(),
                source: "/dev/sda1".into(),
            },
            atomos_mounts::Mount {
                id: 1,
                device: "8:2".to_owned(),
                root: std::path::PathBuf::from("/"),
                point: PathBuf::from("/srv/work"),
                options: Vec::new(),
                kind: "btrfs".to_owned(),
                source: "/dev/sda2".into(),
            },
        ]
    }

    #[test]
    fn on_a_disk_of_4096_byte_sectors_the_kernel_s_partitions_are_held_to_the_plan_in_bytes() {
        // On a disk of 4096-byte sectors the kernel still counts in 512
        // bytes: the ESP found by its byte, the other system's partition
        // below the slots, and the mounted ESP refused (decision 0133).
        let directory = tempfile::tempdir().expect("a directory");
        let disk = directory.path().join("disk.raw");
        let block = directory.path().join("block");
        as_the_kernel_knows_it(&block, "sda1", ESP, "8:1");
        as_the_kernel_knows_it(&block, "sda2", THEIRS, "8:2");
        let mounts = the_esp_and_another_mounted();
        let large = directory.path().join("large.raw");
        a_disk_beside_another_system_in(
            &large,
            (&[], "Basic data partition"),
            atomos_image::sector::Size::Bytes4096,
        );
        let plan = Plan::of(
            &File::open(&large).expect("opened"),
            SECTORS * 512,
            atomos_image::sector::Size::Bytes4096,
        )
        .expect("a plan in 4096-byte sectors");
        assert_eq!(plan.esp.0, ESP.0 / 8, "counted in the disk's sectors");
        assert_eq!(
            unmounted(&disk, ((8, 0), &plan), &block, &mounts[1..]).expect("not the ESP"),
            Some("8:1".to_owned()),
            "the ESP found by its byte, the other system's partition below the slots"
        );
        let mounted = unmounted(&disk, ((8, 0), &plan), &block, &mounts).expect_err("mounted");
        assert!(
            mounted.to_string().contains("mounted at /boot/efi"),
            "{}",
            atomos_error::said(mounted.as_ref())
        );
        as_the_kernel_knows_it(&block, "sda3", (plan.beside.slots[2].0 * 8, 64), "8:3");
        assert!(
            unmounted(&disk, ((8, 0), &plan), &block, &[])
                .expect_err("stale")
                .to_string()
                .contains("where the slots go"),
        );
    }

    #[test]
    fn the_esp_s_own_device_is_opened_for_this_alone_and_one_in_use_is_refused() {
        let directory = tempfile::tempdir().expect("a directory");
        let nodes = directory.path();
        assert!(esp_device(None, nodes).expect("none").is_none());
        assert!(esp_device(Some("8:1"), nodes).expect("no node").is_none());
        std::fs::write(nodes.join("8:1"), [0u8; 4096]).expect("a node");
        // A file where a device is: through the cache, aligned to nothing;
        // a device goes past it as `direct::device_past_the_cache` says.
        let (opened, alignment) = esp_device(Some("8:1"), nodes)
            .expect("opened")
            .expect("a device");
        assert_eq!(alignment, Alignment::CACHED);
        let flags = atomos_syscall::fs::fcntl_getfl(&opened).expect("its flags");
        assert!(
            !flags.contains(atomos_syscall::fs::OFlags::DIRECT),
            "{flags:?}"
        );
        std::fs::create_dir(nodes.join("8:2")).expect("no device");
        assert!(esp_device(Some("8:2"), nodes).is_err());
        let busy = held(
            &nodes.join("8:1"),
            std::io::Error::from_raw_os_error(atomos_syscall_process::Errno::BUSY.raw_os_error()),
        );
        assert!(
            busy.to_string()
                .contains("is mounted or held by another program"),
            "{busy}"
        );
        let other = held(&nodes.join("8:1"), std::io::Error::other("refused"));
        assert!(format!("{other:#}").ends_with("8:1: refused"), "{other:#}");
    }
}
