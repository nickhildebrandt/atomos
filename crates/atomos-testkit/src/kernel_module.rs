// SPDX-License-Identifier: Apache-2.0

//! A kernel module's ELF object as Kbuild writes one, as far as a reader of
//! its `.modinfo` reads it: what `atomos-kernel-modules`'s own tests and the
//! kernel step's read, made one way for both (§5d rule 30) by the one
//! writer of a test's ELF files ([`crate::elf::Builder`]); and Linux
//! 7.3.10's own module tree and some of its modules' `.modinfo`, which the
//! reader's tests and the build's initramfs differential read.

/// A module's object: a relocatable object for x86-64 whose `.modinfo`
/// holds `entries`, each ended by a zero byte, and the table of section
/// names -- and, with `extended`, numbered as those of an object of more
/// than 65,279 sections are, its count and its names' index in the first
/// section header.
#[must_use]
pub fn object_with(entries: &[&str], extended: bool) -> Vec<u8> {
    let modinfo: Vec<u8> = entries
        .iter()
        .flat_map(|entry| entry.bytes().chain([0]))
        .collect();
    let mut object = crate::elf::Builder::relocatable();
    object.section(".modinfo", crate::elf::SHT_PROGBITS, &modinfo);
    if extended {
        object.extended_numbering();
    }
    object.bytes()
}

/// [`object_with`], numbered as nearly every module is.
#[must_use]
pub fn object(entries: &[&str]) -> Vec<u8> {
    object_with(entries, false)
}

/// Linux 7.3.10's own files of its module tree, by name, as `depmod`
/// wrote them for a build of its defconfig with the disks' drivers,
/// dm-verity, ext4, FAT and some firmware-loading cards as modules,
/// compressed with zstd (`data/linux-7.3/make-fixtures.sh`): what the
/// reader's tests and the initramfs's differential read alike (§5d rules
/// 7 and 30).
pub const LINUX_7_3: [(&str, &str); 5] = [
    ("modules.dep", include_str!("../data/linux-7.3/modules.dep")),
    (
        "modules.softdep",
        include_str!("../data/linux-7.3/modules.softdep"),
    ),
    (
        "modules.weakdep",
        include_str!("../data/linux-7.3/modules.weakdep"),
    ),
    (
        "modules.alias",
        include_str!("../data/linux-7.3/modules.alias"),
    ),
    (
        "modules.builtin",
        include_str!("../data/linux-7.3/modules.builtin"),
    ),
];

/// The `.modinfo` of six of Linux 7.3.10's modules, by the module's name,
/// as `objcopy --only-section=.modinfo` keeps it of the object Kbuild
/// built (`data/linux-7.3/make-fixtures.sh`).
pub const LINUX_7_3_MODINFO: [(&str, &[u8]); 6] = [
    (
        "dm-verity",
        include_bytes!("../data/linux-7.3/dm-verity.modinfo.o"),
    ),
    ("e100", include_bytes!("../data/linux-7.3/e100.modinfo.o")),
    (
        "efivarfs",
        include_bytes!("../data/linux-7.3/efivarfs.modinfo.o"),
    ),
    ("ext4", include_bytes!("../data/linux-7.3/ext4.modinfo.o")),
    ("r8169", include_bytes!("../data/linux-7.3/r8169.modinfo.o")),
    (
        "squashfs",
        include_bytes!("../data/linux-7.3/squashfs.modinfo.o"),
    ),
];

/// The file `name` of [`LINUX_7_3`]; `None` for a name it does not hold.
#[must_use]
pub fn linux_7_3(name: &str) -> Option<&'static str> {
    LINUX_7_3
        .iter()
        .find(|(file, _)| *file == name)
        .map(|(_, text)| *text)
}

/// The `.modinfo` of the module `name` of [`LINUX_7_3_MODINFO`]; `None`
/// for a module it does not hold.
#[must_use]
pub fn linux_7_3_modinfo(name: &str) -> Option<&'static [u8]> {
    LINUX_7_3_MODINFO
        .iter()
        .find(|(module, _)| *module == name)
        .map(|(_, bytes)| *bytes)
}
