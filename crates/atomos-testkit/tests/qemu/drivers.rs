// SPDX-License-Identifier: Apache-2.0

//! The kernel's modules a guest's initramfs carries, out of Debian's
//! kernel: those that find the slot and read it ([`disk_drivers`]), with the
//! `modules.dep` and `modules.alias` `depmod` would write for them, read out
//! of each module's `.modinfo` ([`module_info`]); and in a measured run
//! (roadmap M0.101) those of the machine's share, with the first program
//! that mounts it ([`measured`]).

use std::collections::BTreeMap;

use atomos_image::initramfs::{Content as Entry, Initramfs};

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

/// Of [`MODULES`], those that find the slot and read it through dm-verity:
/// what an image's initramfs carries for its disks (decision 0061) -- the
/// kernel's hash for programs among them, which `atomos-init` tells the slot
/// by its verity partition's top block with (decision 0067), and efivarfs,
/// through which it reads the entry systemd-boot started and so the version,
/// as the build's `deliver` carries it.
pub(super) const FOR_THE_DISKS: [&str; 8] = [
    "drivers/block/virtio_blk.ko.xz",
    "drivers/md/dm-bufio.ko.xz",
    "drivers/md/dm-mod.ko.xz",
    "drivers/md/dm-verity.ko.xz",
    "lib/reed_solomon/reed_solomon.ko.xz",
    "crypto/af_alg.ko.xz",
    "crypto/algif_hash.ko.xz",
    "fs/efivarfs/efivarfs.ko.xz",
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

/// What an image's initramfs carries for its disks ([`FOR_THE_DISKS`]),
/// each at its place below the kernel's module directory, with the
/// `modules.dep` and `modules.alias` of just them -- as the build's
/// `deliver` takes them out of what `depmod` wrote, read here as `depmod`
/// reads them: out of each module's `.modinfo`, what it depends on and the
/// devices it is for.
pub(super) fn disk_drivers(parts: &Parts) -> Vec<(String, Vec<u8>)> {
    drivers_of(parts, &FOR_THE_DISKS)
}

/// The modules `relatives` -- of [`MODULES`], each with every module it
/// needs among them -- at their places below the kernel's module
/// directory, with the `modules.dep` and `modules.alias` `depmod` would
/// write for just them.
pub(super) fn drivers_of(parts: &Parts, relatives: &[&str]) -> Vec<(String, Vec<u8>)> {
    let named: BTreeMap<String, (String, ModuleInfo)> = relatives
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
    let mut dependencies = String::new();
    let mut aliases = String::new();
    let mut out = Vec::new();
    for relative in relatives {
        let file = relative.rsplit('/').next().unwrap_or(relative);
        let name = file.trim_end_matches(".ko.xz").replace('-', "_");
        let (path, info) = &named[&name];
        dependencies.push_str(path);
        dependencies.push(':');
        for need in needs(&name) {
            dependencies.push(' ');
            dependencies.push_str(&named[&need].0);
        }
        dependencies.push('\n');
        for alias in &info.aliases {
            aliases.push_str("alias ");
            aliases.push_str(alias);
            aliases.push(' ');
            aliases.push_str(&name);
            aliases.push('\n');
        }
        out.push((path.clone(), parts.module(relative)));
    }
    out.push(("modules.dep".to_owned(), dependencies.into_bytes()));
    out.push(("modules.alias".to_owned(), aliases.into_bytes()));
    out
}

/// What a module's `.modinfo` says that `depmod` reads: the modules it
/// depends on, and the devices it is for.
pub(super) struct ModuleInfo {
    pub(super) depends: Vec<String>,
    pub(super) aliases: Vec<String>,
}

/// The `.modinfo` of a module compressed as Debian ships it: xz, around a
/// relocatable ELF whose section of that name holds `key=value` strings,
/// each ended by a NUL.
pub(super) fn module_info(compressed: &[u8]) -> ModuleInfo {
    let mut module = Vec::new();
    std::io::Read::read_to_end(&mut liblzma::read::XzDecoder::new(compressed), &mut module)
        .expect("a module xz unpacks");
    let number = |at: usize, width: usize| -> usize {
        let mut bytes = [0u8; 8];
        bytes[..width].copy_from_slice(&module[at..at + width]);
        usize::try_from(u64::from_le_bytes(bytes)).expect("a size")
    };
    assert_eq!(&module[..5], b"\x7fELF\x02", "a module is a 64-bit ELF");
    let (table, entry, count, strings_at) = (
        number(0x28, 8),
        number(0x3a, 2),
        number(0x3c, 2),
        number(0x3e, 2),
    );
    let section = |index: usize| {
        let header = table + index * entry;
        let (offset, length) = (number(header + 0x18, 8), number(header + 0x20, 8));
        (number(header, 4), &module[offset..offset + length])
    };
    let (_, strings) = section(strings_at);
    let named = |at: usize| {
        let rest = &strings[at..];
        &rest[..rest
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(rest.len())]
    };
    let modinfo = (0..count)
        .map(section)
        .find(|(name, _)| named(*name) == b".modinfo")
        .expect("a module has a .modinfo")
        .1;
    let mut info = ModuleInfo {
        depends: Vec::new(),
        aliases: Vec::new(),
    };
    for entry in modinfo.split(|byte| *byte == 0) {
        let entry = String::from_utf8_lossy(entry);
        if let Some(depends) = entry.strip_prefix("depends=") {
            info.depends.extend(
                depends
                    .split(',')
                    .filter(|one| !one.is_empty())
                    .map(str::to_owned),
            );
        } else if let Some(alias) = entry.strip_prefix("alias=") {
            info.aliases.push(alias.to_owned());
        }
    }
    info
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
    use std::fmt::Write as _;

    use atomos_engine::measured;

    if atomos_testkit::measured::measurement().is_none() {
        return line.to_owned();
    }
    let depends: BTreeMap<String, Vec<String>> = FOR_THE_SHARE
        .iter()
        .map(|relative| {
            let file = relative.rsplit('/').next().unwrap_or(relative);
            let name = file.trim_end_matches(".ko.xz").replace('-', "_");
            (name, module_info(&parts.module(relative)).depends)
        })
        .collect();
    let path_of = |name: &str| {
        let wanted = name.replace('-', "_");
        FOR_THE_SHARE
            .iter()
            .find(|relative| {
                relative
                    .rsplit('/')
                    .next()
                    .is_some_and(|file| file.trim_end_matches(".ko.xz").replace('-', "_") == wanted)
            })
            .map_or_else(
                || panic!("{name} is needed by the share and not in FOR_THE_SHARE"),
                |relative| format!("kernel/{relative}"),
            )
    };
    let mut dependencies = String::new();
    for (name, needs) in &depends {
        let needs: Vec<String> = needs.iter().map(|need| path_of(need)).collect();
        writeln!(dependencies, "{}: {}", path_of(name), needs.join(" ")).unwrap();
    }
    let order = measured::ordered(&dependencies)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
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
