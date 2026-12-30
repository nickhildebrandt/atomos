// SPDX-License-Identifier: Apache-2.0

//! A measured image's share (roadmap M0.101): what `atomos-init` and the
//! build that lays it out (`atomos_engine::measured`) both name.
//!
//! A measured image is one whose `atomos-init` keeps LLVM's coverage
//! counters, as stage 3's coverage builds it (`cargo llvm-cov`, with
//! `--cfg=coverage`). Its counters are mapped from their file before its
//! `main` (LLVM's continuous mode), so the machine's share -- a file of the
//! host's, given it as persistent memory -- has to be mounted before the
//! `atomos-init` whose counts are kept starts. The image's command line
//! names the record in LLVM's own variable ([`VARIABLE`]), which the kernel
//! hands the first process as its environment; that first process, finding
//! the share not yet mounted, moves its own record out of the way to
//! [`FIRST_START`], loads [`DRIVERS`], waits for [`DEVICE`], mounts it at
//! [`IN_THE_INITRAMFS`], says [`KEPT`] and starts itself again, now counted
//! on the share, where the start again carries the first start's record in
//! beside its own, named [`FIRST`] before -- or says [`UNKEPT`] and goes on
//! unmeasured. Only a build for measuring has that code; one built to ship
//! never does.

/// The drivers the share needs, by their modules' names: persistent memory
/// over virtio, its block device, and ext4. What each needs comes from the
/// initramfs's tree of modules, as every driver `atomos-init` loads does.
pub const DRIVERS: &[&str] = &["virtio_pmem", "nd_pmem", "ext4"];

/// The share's device, made in `/dev` some time after its drivers are
/// loaded: libnvdimm registers its devices in an asynchronous domain of its
/// own, which a module's load does not wait for (Linux 6.12,
/// `drivers/nvdimm/bus.c`'s `nd_async_domain`), so `atomos-init` waits for
/// devtmpfs to make it -- told by inotify, [`PATIENCE`] at most.
pub const DEVICE: &str = "/dev/pmem0";

/// How long the share's device is waited for: what the shell that mounted
/// the share before gave it.
pub const PATIENCE: std::time::Duration = std::time::Duration::from_secs(5);

/// Where the first start's record goes before the share is mounted over
/// where it was made: outside [`IN_THE_INITRAMFS`], in the initramfs, so
/// the start again finds it and carries it onto the share.
pub const FIRST_START: &str = "/atomos-measurement-first-start";

/// What the first start's record is named before its own name on the share,
/// beside the start again's of the same process and program.
pub const FIRST: &str = "first-start-";

/// Where the share is mounted in the initramfs, for `atomos-init`: under
/// `/mnt`, which `atomos-init` keeps when it frees the initramfs.
pub const IN_THE_INITRAMFS: &str = "/mnt/atomos-measurement";

/// Where a measured image's initramfs carries what it lays over the root
/// for systemd -- the share's mount unit and each atomos unit's drop-in
/// naming its record (`atomos_engine::deliver::measurement_laid_over`) --
/// the root's paths below it: a layer of its own, which only a measured
/// `atomos-init` reads, and lays over the root wherever it is. Never the
/// test's layer (`atomos_image_names::TEST_LAYER`), which `atomos-init`
/// lays only under a test image's line: a measured image boots as it
/// ships as well as fitted for a test.
pub const LAID_OVER: &str = "/atomos/measured";

/// Each record's name in the share, as LLVM's runtime takes it: the
/// process, the program's signature for its merging, continuous counting.
pub const RECORD: &str = "%p-%m%c.profraw";

/// What a measured image's command line carries beyond its own: LLVM's
/// variable naming the record on the share, [`IN_THE_INITRAMFS`] and
/// [`RECORD`], which the kernel hands `atomos-init` as its environment.
pub const VARIABLE: &str = "LLVM_PROFILE_FILE=/mnt/atomos-measurement/%p-%m%c.profraw";

/// What `atomos-init` says, on the kernel's log, when the machine's share
/// is mounted and the boot's counters land in it.
pub const KEPT: &str = "atomos-measurement: this boot's counters are kept on the share";

/// What it says when the machine has none, and the boot goes unmeasured.
pub const UNKEPT: &str =
    "atomos-measurement: the machine has no share, and this boot's counters are not kept";

#[cfg(test)]
mod tests {
    #[test]
    fn the_variable_names_the_record_on_the_share_as_llvm_s_runtime_reads_it() {
        // Requirement: roadmap M0.101 -- each process's record on the share.
        // Technique: equality with the parts. Oracle: LLVM's runtime reads
        // `LLVM_PROFILE_FILE`, and the kernel hands a `name=value` it does
        // not know, whose name has no dot, to the first process as its
        // environment (Linux 6.12, `init/main.c`, `unknown_bootoption`).
        use super::{IN_THE_INITRAMFS, RECORD, VARIABLE};
        assert_eq!(
            VARIABLE,
            format!("LLVM_PROFILE_FILE={IN_THE_INITRAMFS}/{RECORD}")
        );
        let (name, _) = VARIABLE.split_once('=').expect("a name and a value");
        assert!(!name.contains('.') && !VARIABLE.contains(' '), "{VARIABLE}");
        assert!(IN_THE_INITRAMFS.starts_with("/mnt/"), "kept when freed");
        // The first start's record goes where the share is not mounted.
        assert!(!super::FIRST_START.starts_with(IN_THE_INITRAMFS));
    }
}
