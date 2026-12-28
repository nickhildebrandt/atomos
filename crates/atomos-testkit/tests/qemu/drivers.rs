// SPDX-License-Identifier: Apache-2.0

//! The kernel's modules a guest's initramfs carries, out of Debian's
//! kernel: those `atomos-init` loads ([`initramfs_modules`]), with the
//! `modules.dep`, `modules.softdep` and `modules.alias` `depmod` would write
//! for them, read out of each module's `.modinfo` by the one reader of the
//! kernel's modules ([`atomos_kernel_modules::modinfo`]); and in a measured
//! run (roadmap M0.101) those of the machine's share, with the first program
//! that mounts it ([`measured`]).

use std::collections::BTreeMap;

use atomos_archive_decoder::{Bounds, PRESET_MEMORY, Xz, decode};
use atomos_image::initramfs::{Content as Entry, Initramfs};
use atomos_kernel_modules::builtin::Builtin;
use atomos_kernel_modules::modinfo::{self, Modinfo};
use atomos_kernel_modules::soft::{self, Softdep};
use atomos_kernel_modules::tree::Tree;
use atomos_kernel_modules::{aliases, dependencies};

use super::Parts;

/// Of [`MODULES`], the drivers of a measured machine's share and every
/// module they need (`atomos_engine::measured::DRIVERS`, roadmap M0.101).
pub(super) const FOR_THE_SHARE: [&str; 10] = [
    "crypto/crc32c_generic.ko.xz",
    "drivers/nvdimm/libnvdimm.ko.xz",
    "drivers/nvdimm/nd_virtio.ko.xz",
    "drivers/nvdimm/virtio_pmem.ko.xz",
    "drivers/nvdimm/nd_btt.ko.xz",
    "drivers/nvdimm/nd_pmem.ko.xz",
    "fs/jbd2/jbd2.ko.xz",
    "fs/mbcache.ko.xz",
    "lib/crc16.ko.xz",
    "fs/ext4/ext4.ko.xz",
];

/// Where a measured guest's first program finds the `busybox` it is a
/// script of: apart from `/bin`, where `atomos-init` looks for a rescue
/// shell, so that a measured guest's init finds the shells an unmeasured
/// one does.
pub(super) const MEASUREMENT_SHELL: &str = "atomos/measurement/busybox";

/// Of [`MODULES`], those an image's initramfs carries for `atomos-init`
/// (decision 0061, roadmap M15.71): squashfs and the overlay, the system is
/// mounted with; the disk's driver; those that read the slot through
/// dm-verity -- the kernel's hash for programs among them, which
/// `atomos-init` tells the slot by its verity partition's top block with
/// (decision 0067); efivarfs, through which it reads the entry
/// systemd-boot started and so the version; and a USB stick's, from its
/// xHCI controller to its SCSI disk, as the build's `deliver` carries them.
pub(super) const FOR_THE_INITRAMFS: [&str; 18] = [
    "fs/squashfs/squashfs.ko.xz",
    "fs/overlayfs/overlay.ko.xz",
    "drivers/block/virtio_blk.ko.xz",
    "drivers/md/dm-bufio.ko.xz",
    "drivers/md/dm-mod.ko.xz",
    "drivers/md/dm-verity.ko.xz",
    "lib/reed_solomon/reed_solomon.ko.xz",
    "crypto/af_alg.ko.xz",
    "crypto/algif_hash.ko.xz",
    "fs/efivarfs/efivarfs.ko.xz",
    "drivers/usb/common/usb-common.ko.xz",
    "drivers/usb/core/usbcore.ko.xz",
    "drivers/usb/host/xhci-hcd.ko.xz",
    "drivers/usb/host/xhci-pci.ko.xz",
    "drivers/scsi/scsi_common.ko.xz",
    "drivers/scsi/scsi_mod.ko.xz",
    "drivers/usb/storage/usb-storage.ko.xz",
    "drivers/scsi/sd_mod.ko.xz",
];

/// The modules the image's root carries for `atomos-init` to mount the ESP
/// with, beside the disks' own: FAT, its long names and the two character
/// sets Debian's kernel mounts it with by default (`esp::FAT_MODULES`).
pub(super) const FOR_THE_ESP: [&str; 4] = [
    "fs/fat/fat.ko.xz",
    "fs/fat/vfat.ko.xz",
    "fs/nls/nls_cp437.ko.xz",
    "fs/nls/nls_ascii.ko.xz",
];

/// What an image's initramfs carries for `atomos-init`
/// ([`FOR_THE_INITRAMFS`]), each at its place below the kernel's module
/// directory, with the `modules.dep`, `modules.softdep` and `modules.alias`
/// of just them -- as the build's `deliver` takes them out of what `depmod`
/// wrote, read here as `depmod` reads them: out of each module's
/// `.modinfo`, what it depends on, what it loads around itself and the
/// devices it is for.
pub(super) fn initramfs_modules(parts: &Parts) -> Vec<(String, Vec<u8>)> {
    drivers_of(parts, &FOR_THE_INITRAMFS)
}

/// The modules `relatives` -- of [`MODULES`], each with every module it
/// needs among them -- at their places below the kernel's module
/// directory, with the `modules.dep`, `modules.softdep` and `modules.alias`
/// `depmod` would write for just them.
pub(super) fn drivers_of(parts: &Parts, relatives: &[&str]) -> Vec<(String, Vec<u8>)> {
    let named: BTreeMap<String, (String, Modinfo)> = relatives
        .iter()
        .map(|relative| {
            let file = relative.rsplit('/').next().unwrap_or(relative);
            let name = file.trim_end_matches(".ko.xz").replace('-', "_");
            let info = module_info(&parts.module(relative));
            (name, (format!("kernel/{relative}"), info))
        })
        .collect();
    // Every module a module needs, its needs' needs among them, each after
    // whatever needs it: the order `modules.dep` lists them in.
    let needs = |name: &str| -> Vec<String> {
        let mut order: Vec<String> = Vec::new();
        let mut pending: Vec<String> = named[name].1.depends.clone();
        while let Some(next) = pending.pop() {
            let next = next.replace('-', "_");
            order.retain(|there| *there != next);
            pending.extend(named[&next].1.depends.iter().cloned());
            order.push(next);
        }
        order
    };
    let mut listed = String::new();
    let mut softdeps = String::from("# Soft dependencies extracted from modules themselves.\n");
    let mut answered = String::new();
    let mut out = Vec::new();
    for relative in relatives {
        let file = relative.rsplit('/').next().unwrap_or(relative);
        let name = file.trim_end_matches(".ko.xz").replace('-', "_");
        let (path, info) = &named[&name];
        listed.push_str(path);
        listed.push(':');
        for need in needs(&name) {
            listed.push(' ');
            listed.push_str(&named[&need].0);
        }
        listed.push('\n');
        for alias in &info.alias {
            answered.push_str("alias ");
            answered.push_str(alias);
            answered.push(' ');
            answered.push_str(&name);
            answered.push('\n');
        }
        for placement in &info.softdep {
            softdeps.push_str(
                &Softdep {
                    module: name.clone(),
                    placement: placement.clone(),
                }
                .written(),
            );
        }
        out.push((path.clone(), parts.module(relative)));
    }
    out.push((dependencies::FILE.to_owned(), listed.into_bytes()));
    out.push((soft::SOFTDEP_FILE.to_owned(), softdeps.into_bytes()));
    out.push((aliases::FILE.to_owned(), answered.into_bytes()));
    out
}

/// The `.modinfo` of a module compressed as Debian ships it -- xz, around a
/// relocatable ELF -- read by the one reader of it.
pub(super) fn module_info(compressed: &[u8]) -> Modinfo {
    let everything = Bounds {
        expanded_bytes: u64::MAX,
        memory_bytes: PRESET_MEMORY,
    };
    let module = decode(Xz, compressed, everything).expect("a module xz unpacks");
    modinfo::read(&module).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// In a measured run (`atomos_testkit::measured`, roadmap M0.101), `fs`
/// given what a measured image's initramfs carries for its machine's share
/// -- its drivers, in the order the build's `atomos_engine::measured::ordered`
/// loads them, which `modules.dep` is written for here out of each
/// module's `.modinfo`, as `depmod` writes it; a `busybox` of its own; and
/// the first program that mounts the share and becomes `/init` -- and
/// `line`, the UKI's command line, with the parameter that starts that
/// program; `line` as it is in any other run.
pub(super) fn measured(parts: &Parts, fs: &mut Initramfs, line: &str) -> String {
    use atomos_engine::measured;

    if atomos_testkit::measured::measurement().is_none() {
        return line.to_owned();
    }
    let files: BTreeMap<String, String> = drivers_of(parts, &FOR_THE_SHARE)
        .into_iter()
        .filter(|(path, _)| !path.starts_with("kernel/"))
        .map(|(path, bytes)| (path, String::from_utf8(bytes).expect("text")))
        .collect();
    let said = |error: &dyn std::error::Error| atomos_error::said(error);
    let tree = Tree::new(
        dependencies::read(&files[dependencies::FILE])
            .unwrap_or_else(|error| panic!("{}", said(&error))),
        soft::read(&files[soft::SOFTDEP_FILE]).unwrap_or_else(|error| panic!("{}", said(&error))),
        aliases::read(&files[aliases::FILE]).unwrap_or_else(|error| panic!("{}", said(&error))),
        Builtin::default(),
    );
    let order: Vec<String> = measured::ordered(&tree)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .iter()
        .map(|module| module.path.clone())
        .collect();
    let mut names = Vec::new();
    for path in &order {
        let relative = path.trim_start_matches("kernel/");
        let name = relative.rsplit('/').next().unwrap_or(relative);
        fs.add(
            &format!("{}/{name}", measured::DRIVERS_IN_THE_ARCHIVE),
            0o644,
            Entry::File(parts.module(relative)),
        )
        .unwrap();
        names.push(name);
    }
    fs.add(MEASUREMENT_SHELL, 0o755, Entry::File(parts.busybox.clone()))
        .unwrap();
    fs.add(
        measured::INIT,
        0o755,
        Entry::File(measured::first_program(&format!("/{MEASUREMENT_SHELL}"), &names).into_bytes()),
    )
    .unwrap();
    measured_line(line)
}

/// `line`, the UKI's command line, as a guest of this run is started with
/// it: in a measured run with the parameter that starts the measurement's
/// first program ([`measured`]).
pub(super) fn measured_line(line: &str) -> String {
    match atomos_testkit::measured::measurement() {
        Some(_) => format!("{line}{}", atomos_engine::measured::PARAMETER),
        None => line.to_owned(),
    }
}
