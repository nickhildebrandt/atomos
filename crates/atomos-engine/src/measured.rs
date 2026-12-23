// SPDX-License-Identifier: Apache-2.0

//! A measured image (roadmap M0.101): one built from programs that keep
//! LLVM's coverage counters, as stage 3's coverage builds them, so that what
//! atomos's programs run inside a machine -- its kernel's devices, its TPM,
//! its network cards -- is counted with what the host's tests run, in one
//! report.
//!
//! An image is measured when its `atomos-init` is: a program built with
//! `-C instrument-coverage` carries the counters' section
//! ([`atomos_image::elf::measured`]), and one built to ship never does, so
//! no image that ships is ever measured. What a measured image carries
//! beyond the image it was built as:
//!
//! - **The share's drivers and a first program before `atomos-init`**, in
//!   its initramfs: the machine's measurement is a file of the host's,
//!   given it as persistent memory (`atomos_qemu`'s `Measurement`), which
//!   the kernel reaches through `virtio_pmem` and `nd_pmem` and mounts as
//!   ext4 with direct access -- each count a program makes is then in the
//!   host's file the moment it is made, whatever ends the machine. The
//!   counters of a program are mapped from their file before its `main`
//!   (LLVM's continuous mode), so `atomos-init`'s file has to be on the
//!   share before `atomos-init` starts: the kernel is told to start
//!   [`INIT`] first (`rdinit=`, [`PARAMETER`]), a script of the
//!   initramfs's own `busybox` that loads the drivers, mounts the share at
//!   [`IN_THE_INITRAMFS`] -- under `/mnt`, which `atomos-init` keeps when it
//!   frees the initramfs -- names it to `atomos-init` in `LLVM_PROFILE_FILE`
//!   and becomes `atomos-init`. A machine with no share starts unmeasured,
//!   said on its console.
//! - **The share mounted again for systemd's units, and each atomos unit
//!   told it**, in the archive `atomos-init` lays over the root
//!   ([`crate::deliver::TEST_LAYER`]): a mount unit at [`IN_THE_SYSTEM`],
//!   before the local file systems, and a drop-in for every unit whose name
//!   begins `atomos-` -- system and user units alike -- naming the record
//!   there in `LLVM_PROFILE_FILE` and opening the share to a unit's own
//!   sandbox. A process a unit starts inherits it. `deliver` writes them
//!   under `/usr/lib/systemd`, where the image's own units are.
//!
//! What is counted is therefore what `atomos-init` runs and what an atomos
//! unit runs, with what each starts. A program something else starts --
//! `atomos-update`, which udev runs for a device (`IMPORT{program}`), a
//! command a test types at a shell -- is not told the share, and its counts
//! are not kept: LLVM's runtime says on its standard error that it could
//! not write its record.
//!
//! Each record is named for its process and its program
//! (`%p-%m%c.profraw`): a process of the same number in a later boot of the
//! same program counts on in the same record, as LLVM merges records of one
//! program.

use crate::deliver::Error;

/// The drivers the share needs, by their modules' names, each loaded after
/// what `modules.dep` says it needs: persistent memory over virtio, its
/// block device, and ext4 -- with `crc32c_generic`, which ext4 asks the
/// kernel's crypto API for by name as it mounts, and `modules.dep` does not
/// list (a soft dependency).
pub const DRIVERS: &[&str] = &["crc32c_generic", "virtio_pmem", "nd_pmem", "ext4"];

/// The program the kernel starts first in a measured image's initramfs.
pub const INIT: &str = "atomos/measurement/init";

/// Where its drivers are in the initramfs.
pub const DRIVERS_IN_THE_ARCHIVE: &str = "atomos/measurement/modules";

/// What a measured image's command line carries beyond its own: the kernel
/// starts [`INIT`] first.
pub const PARAMETER: &str = " rdinit=/atomos/measurement/init";

/// Where the share is mounted in the initramfs, for `atomos-init`.
pub const IN_THE_INITRAMFS: &str = "/mnt/atomos-measurement";

/// Where it is mounted in the running system, for every other program.
pub const IN_THE_SYSTEM: &str = "/run/atomos-measurement";

/// Each record's name in the share, as LLVM's runtime takes it: the
/// process, the program's signature for its merging, continuous counting.
pub const RECORD: &str = "%p-%m%c.profraw";

/// The mount unit of the share in the running system, by its escaped name.
pub const MOUNT_UNIT: &str = "run-atomos\\x2dmeasurement.mount";

/// The paths of [`DRIVERS`] and of every module each needs, as
/// `dependencies` -- a kernel's `modules.dep` -- names them, each after what
/// it needs: the order they load in.
///
/// # Errors
///
/// [`Error::Missing`] for a driver `modules.dep` does not name.
pub fn ordered(dependencies: &str) -> Result<Vec<String>, Error> {
    let mut order: Vec<String> = Vec::new();
    for driver in DRIVERS {
        let line = dependencies
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(path, _)| module_name(path) == *driver)
            .ok_or_else(|| Error::Missing {
                what: "driver of the measurement's share",
                path: format!("modules.dep: {driver}"),
                remedy: "a measured image mounts its share with it, and the image's kernel does \
                         not have it as a module",
            })?;
        // `modules.dep` lists everything a module needs, what is needed
        // first last: loaded from the end of the list.
        let (path, needs) = line;
        for needed in needs.split_whitespace().rev().chain([path.trim()]) {
            if !order.iter().any(|known| known == needed) {
                order.push(needed.to_owned());
            }
        }
    }
    Ok(order)
}

/// A module's name, as `modules.dep`'s path says it: its file's, without the
/// ending, a hyphen an underscore.
fn module_name(path: &str) -> String {
    let file = path.trim().rsplit('/').next().unwrap_or_default();
    file.split('.').next().unwrap_or_default().replace('-', "_")
}

/// What the first program says, on the kernel's log, when the machine's
/// share is mounted and the boot's counters land in it.
pub const KEPT: &str = "atomos-measurement: this boot's counters are kept on the share";

/// What it says when the machine has none, and the boot goes unmeasured.
pub const UNKEPT: &str =
    "atomos-measurement: the machine has no share, and this boot's counters are not kept";

/// The first program of a measured image's initramfs, a script of the
/// `busybox` at `busybox` there, which loads `modules` -- the files under
/// [`DRIVERS_IN_THE_ARCHIVE`], in the order they load in -- mounts the share
/// and becomes `atomos-init`, `/init`, with the share named to it; with
/// none, it becomes `atomos-init` unmeasured. What it says goes to the
/// kernel's log, the one console the initramfs has. `/dev` is mounted for
/// the share's device and taken away again, so that `atomos-init` finds the
/// initramfs as it finds an unmeasured one.
#[must_use]
pub fn first_program(busybox: &str, modules: &[&str]) -> String {
    let said = |what: &str| format!("echo \"{what}\" >/dev/kmsg");
    format!(
        "#!{busybox} sh\n\
         # A measured image's first program (atomos, roadmap M0.101).\n\
         B={busybox}\n\
         $B mount -t devtmpfs devtmpfs /dev\n\
         for module in {modules}; do\n\
         \x20   $B insmod /{DRIVERS_IN_THE_ARCHIVE}/$module || {refused}\n\
         done\n\
         n=0\n\
         while [ ! -b /dev/pmem0 ] && [ $n -lt 50 ]; do $B usleep 100000; n=$((n + 1)); done\n\
         $B mkdir -p {IN_THE_INITRAMFS}\n\
         if [ -b /dev/pmem0 ] && $B mount -t ext4 -o dax=always,sync /dev/pmem0 {IN_THE_INITRAMFS}; then\n\
         \x20   $B chmod 1777 {IN_THE_INITRAMFS}\n\
         \x20   export LLVM_PROFILE_FILE={IN_THE_INITRAMFS}/{RECORD}\n\
         \x20   {kept}\n\
         else\n\
         \x20   {unkept}\n\
         fi\n\
         $B umount /dev\n\
         exec /init \"$@\"\n",
        modules = modules.join(" "),
        refused = said("atomos-measurement: $module did not load"),
        kept = said(KEPT),
        unkept = said(UNKEPT),
    )
}

#[cfg(test)]
mod tests {
    use super::{DRIVERS, first_program, ordered};
    use crate::deliver::Error;

    /// The lines of Debian 13's `modules.dep` that name the share's drivers,
    /// and two that do not.
    const DEPENDENCIES: &str = "kernel/fs/mbcache.ko.xz:\n\
        kernel/fs/ext4/ext4.ko.xz: kernel/lib/crc16.ko.xz kernel/fs/mbcache.ko.xz \
        kernel/fs/jbd2/jbd2.ko.xz\n\
        kernel/fs/jbd2/jbd2.ko.xz:\n\
        kernel/lib/crc16.ko.xz:\n\
        kernel/crypto/crc32c_generic.ko.xz:\n\
        kernel/drivers/nvdimm/libnvdimm.ko.xz:\n\
        kernel/drivers/nvdimm/nd_pmem.ko.xz: kernel/drivers/nvdimm/nd_btt.ko.xz \
        kernel/drivers/nvdimm/libnvdimm.ko.xz\n\
        kernel/drivers/nvdimm/nd_btt.ko.xz: kernel/drivers/nvdimm/libnvdimm.ko.xz\n\
        kernel/drivers/nvdimm/virtio_pmem.ko.xz: kernel/drivers/nvdimm/nd_virtio.ko.xz \
        kernel/drivers/nvdimm/libnvdimm.ko.xz\n\
        kernel/drivers/nvdimm/nd_virtio.ko.xz:\n\
        kernel/fs/xfs/xfs.ko.xz: kernel/lib/libcrc32c.ko.xz\n";

    #[test]
    fn the_share_s_drivers_load_each_after_what_it_needs_and_none_twice() {
        let order = ordered(DEPENDENCIES).expect("every driver named");
        let names: Vec<&str> = order
            .iter()
            .map(|path| path.rsplit('/').next().unwrap_or_default())
            .collect();
        assert_eq!(
            names,
            [
                "crc32c_generic.ko.xz",
                "libnvdimm.ko.xz",
                "nd_virtio.ko.xz",
                "virtio_pmem.ko.xz",
                "nd_btt.ko.xz",
                "nd_pmem.ko.xz",
                "jbd2.ko.xz",
                "mbcache.ko.xz",
                "crc16.ko.xz",
                "ext4.ko.xz",
            ]
        );
        assert!(order[0].starts_with("kernel/crypto/"));
    }

    #[test]
    fn a_kernel_without_a_driver_of_the_share_is_named_as_the_one_that_lacks_it() {
        let without = DEPENDENCIES
            .lines()
            .filter(|line| !line.starts_with("kernel/fs/ext4/"))
            .collect::<Vec<_>>()
            .join("\n");
        match ordered(&without) {
            Err(Error::Missing { path, .. }) => assert_eq!(path, "modules.dep: ext4"),
            other => panic!("refused, naming ext4: {other:?}"),
        }
        assert_eq!(DRIVERS.last(), Some(&"ext4"));
    }

    #[test]
    fn the_first_program_mounts_the_share_names_it_and_becomes_atomos_init_either_way() {
        let program = first_program("/bin/busybox", &["libnvdimm.ko.xz", "ext4.ko.xz"]);
        assert!(
            program.starts_with("#!/bin/busybox sh\n# A measured image's first program"),
            "{program}"
        );
        assert!(program.contains("\nB=/bin/busybox\n"), "{program}");
        assert!(
            program.contains("for module in libnvdimm.ko.xz ext4.ko.xz; do\n"),
            "{program}"
        );
        assert!(program.contains(
            "$B mount -t ext4 -o dax=always,sync /dev/pmem0 /mnt/atomos-measurement; then\n"
        ));
        assert!(
            program.contains("export LLVM_PROFILE_FILE=/mnt/atomos-measurement/%p-%m%c.profraw\n"),
            "{program}"
        );
        // What it says either way, on the kernel's log, is the line a
        // measured run's test asks for.
        for line in [super::KEPT, super::UNKEPT] {
            assert!(
                program.contains(&format!("echo \"{line}\" >/dev/kmsg\n")),
                "{program}"
            );
        }
        // `/dev` taken away again, and atomos-init started in its place
        // whether or not the share was there.
        assert!(
            program.ends_with("fi\n$B umount /dev\nexec /init \"$@\"\n"),
            "{program}"
        );
        // Under /mnt, which atomos-init keeps when it frees the initramfs.
        assert!(super::IN_THE_INITRAMFS.starts_with("/mnt/"));
    }
}
