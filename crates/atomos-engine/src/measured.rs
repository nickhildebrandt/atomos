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
//!   there in `LLVM_PROFILE_FILE`. A process a unit starts inherits it.
//!   [`crate::deliver::measurement_laid_over`] writes them under
//!   `/usr/lib/systemd`, where the image's own units are.
//! - **The share opened to a sandbox, and to no unit without one**: a
//!   system unit of atomos's in a mount namespace of its own -- as the
//!   image's units, built, say ([`in_a_mount_namespace`]) -- has the
//!   machine's share bound into it (`BindPaths=`), by a drop-in of its own:
//!   writable there whatever the namespace made of `/run`, protected or a
//!   file system of the unit's own, which `ReadWritePaths=` cannot reach
//!   through (measurement 0339, section 2). Every other unit is left as
//!   it is: it writes to the share in the machine's namespace, where it is
//!   open to every program (mode 1777), and is given no namespace the
//!   image it was built as does not give it -- one in which systemd would
//!   hide every other unit's credentials, and keep the mounts it makes
//!   from the machine (roadmap M0.307: the test daemon, which has no
//!   sandbox, could not see the SSH host key's credential it asks of, in
//!   every measured machine). The units a test's
//!   layer adds when a test image is made, after the build -- the test
//!   daemon's and its access points', in the machine's namespace, and
//!   atomos Setup's stand-in, which runs none of atomos's programs -- are
//!   told their record and nothing more.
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

use std::collections::BTreeSet;

use atomos_kernel_modules::Name;
use atomos_kernel_modules::dependencies::Module;
use atomos_kernel_modules::tree::Tree;
use atomos_modulekit::rootfs::Rootfs;

use crate::deliver::Error;

/// The drivers the share needs, by their modules' names: persistent memory
/// over virtio, its block device, and ext4. What each needs -- ext4's
/// checksum among it, which it asks the kernel's crypto API for by name, as
/// its soft dependency says -- comes from the kernel's tree ([`ordered`]).
pub const DRIVERS: &[&str] = &["virtio_pmem", "nd_pmem", "ext4"];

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

/// The modules of [`DRIVERS`] and every module each needs, in the order
/// they load in, as `modprobe` would load them out of `tree` -- the image's
/// kernel's -- each once. A driver built into the kernel is there already,
/// and nothing to load, as the initramfs's own roots are.
///
/// # Errors
///
/// [`Error::Missing`] for a driver the kernel has neither as a module nor
/// built in.
pub fn ordered(tree: &Tree) -> Result<Vec<&Module>, Error> {
    let mut order: Vec<&Module> = Vec::new();
    for driver in DRIVERS {
        let name = Name::new(driver);
        if !tree.knows(&name) {
            return Err(Error::Missing {
                what: "driver of the measurement's share",
                path: format!("modules.dep: {driver}"),
                remedy: "a measured image mounts its share with it, and the image's kernel has \
                         it neither as a module nor built in",
            });
        }
        for module in tree.load_order(&name) {
            if !order.iter().any(|known| known.path == module.path) {
                order.push(module);
            }
        }
    }
    Ok(order)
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

/// The system service units of `image`, by their names, that systemd
/// starts in a mount namespace of their own, each as its file and every
/// drop-in over it say (measurement 0339).
#[must_use]
pub fn in_a_mount_namespace(image: &Rootfs) -> BTreeSet<String> {
    crate::units::services(image)
        .iter()
        .filter(|unit| unit.in_a_mount_namespace())
        .map(|unit| unit.name().to_owned())
        .collect()
}

#[cfg(test)]
mod tests {
    use atomos_kernel_modules::tree::Tree;
    use atomos_kernel_modules::{aliases, builtin, dependencies, soft};

    use super::{DRIVERS, first_program, ordered};
    use crate::deliver::Error;

    /// The lines of Debian 13's `modules.dep` that name the share's drivers,
    /// and two that do not; with ext4's soft dependency, by an alias.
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
        kernel/fs/xfs/xfs.ko.xz: kernel/lib/libcrc32c.ko.xz\n\
        kernel/lib/libcrc32c.ko.xz:\n";

    /// Debian 13's tree of those lines: ext4 asks for the checksum by its
    /// alias, which its soft dependency names.
    fn tree(listed: &str) -> Tree {
        Tree::new(
            dependencies::read(listed).expect("modules.dep"),
            soft::read("softdep ext4 pre: crypto-crc32c\n").expect("modules.softdep"),
            aliases::read("alias crypto-crc32c crc32c_generic\n").expect("modules.alias"),
            builtin::Builtin::default(),
        )
    }

    #[test]
    fn the_share_s_drivers_load_each_after_what_it_needs_and_none_twice() {
        // The checksum ext4 asks the crypto API for comes from its soft
        // dependency, loaded before it, as `modprobe ext4` loads it.
        let tree = tree(DEPENDENCIES);
        let order = ordered(&tree).expect("every driver named");
        let names: Vec<&str> = order
            .iter()
            .map(|module| module.path.rsplit('/').next().unwrap_or_default())
            .collect();
        assert_eq!(
            names,
            [
                "libnvdimm.ko.xz",
                "nd_virtio.ko.xz",
                "virtio_pmem.ko.xz",
                "nd_btt.ko.xz",
                "nd_pmem.ko.xz",
                "jbd2.ko.xz",
                "mbcache.ko.xz",
                "crc16.ko.xz",
                "crc32c_generic.ko.xz",
                "ext4.ko.xz",
            ]
        );
    }

    #[test]
    fn a_kernel_without_a_driver_of_the_share_is_named_as_the_one_that_lacks_it() {
        let without = tree(
            &DEPENDENCIES
                .split_inclusive('\n')
                .filter(|line| !line.starts_with("kernel/fs/ext4/"))
                .collect::<String>(),
        );
        match ordered(&without) {
            Err(Error::Missing { path, .. }) => assert_eq!(path, "modules.dep: ext4"),
            other => panic!("refused, naming ext4: {other:?}"),
        }
        assert_eq!(DRIVERS.last(), Some(&"ext4"));
    }

    #[test]
    fn a_driver_of_the_share_built_into_the_kernel_is_there_and_nothing_to_load() {
        // Requirement: M15.71's one tree, one rule -- a module built in is
        // present, as the initramfs's roots are (the review of 2026-12-23).
        // Technique: example-based, the boundary between a module file and
        // none; oracle: the drivers above with ext4 built in (`=y`).
        let listed: String = DEPENDENCIES
            .split_inclusive('\n')
            .filter(|line| !line.starts_with("kernel/fs/ext4/"))
            .collect();
        let built_in = Tree::new(
            dependencies::read(&listed).expect("modules.dep"),
            soft::read("softdep ext4 pre: crypto-crc32c\n").expect("modules.softdep"),
            aliases::read("alias crypto-crc32c crc32c_generic\n").expect("modules.alias"),
            builtin::read("kernel/fs/ext4/ext4.ko\n").expect("modules.builtin"),
        );
        let order = ordered(&built_in).expect("ext4 is there, built in");
        let names: Vec<&str> = order
            .iter()
            .map(|module| module.path.rsplit('/').next().unwrap_or_default())
            .collect();
        assert_eq!(
            names,
            [
                "libnvdimm.ko.xz",
                "nd_virtio.ko.xz",
                "virtio_pmem.ko.xz",
                "nd_btt.ko.xz",
                "nd_pmem.ko.xz",
            ]
        );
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
